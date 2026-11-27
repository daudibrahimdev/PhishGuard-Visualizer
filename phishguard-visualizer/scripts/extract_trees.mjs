/**
 * Static Read-Only AST Extractor for PhishGuard Random Forest Model
 * Parses ../phishguard-extension/core/ml_model.js (var0..var49)
 * into ./data/forest_trees.json without modifying ml_model.js.
 */

import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const ML_MODEL_PATH = path.resolve(__dirname, '../../phishguard-extension/core/ml_model.js');
const OUTPUT_PATH = path.resolve(__dirname, '../data/forest_trees.json');

function parseTreeBlock(lines, startLine, treeIdx, featureSplitCounts) {
  let cursor = startLine;

  function parseNode() {
    while (cursor < lines.length) {
      const line = lines[cursor].trim();
      if (!line || line === '}') {
        cursor++;
        continue;
      }

      // Match internal split: if (input[13] <= 4.19017481803894) {
      const ifMatch = line.match(/^if\s*\(\s*input\[(\d+)\]\s*<=\s*([^\s)]+)\s*\)\s*\{$/);
      if (ifMatch) {
        const feature = Number(ifMatch[1]);
        const threshold = Number(ifMatch[2]);
        featureSplitCounts[feature] = (featureSplitCounts[feature] || 0) + 1;
        cursor++;

        const left = parseNode();

        // Advance to "} else {"
        while (cursor < lines.length) {
          const nextLine = lines[cursor].trim();
          if (nextLine === '} else {') {
            cursor++;
            break;
          }
          cursor++;
        }

        const right = parseNode();

        // Consume closing "}"
        while (cursor < lines.length) {
          const closeLine = lines[cursor].trim();
          if (closeLine === '}') {
            cursor++;
            break;
          }
          cursor++;
        }

        return { f: feature, t: threshold, l: left, r: right };
      }

      // Match leaf assignment: var0 = [0.0, 1.0];
      const leafMatch = line.match(/^var\d+\s*=\s*\[([^\]]+)\];$/);
      if (leafMatch) {
        const probs = leafMatch[1].split(',').map((s) => Number(s.trim()));
        cursor++;
        return { v: probs };
      }

      throw new Error(`Unexpected syntax in tree ${treeIdx} at line ${cursor + 1}: "${line}"`);
    }
    throw new Error(`Unexpected EOF while parsing tree ${treeIdx}`);
  }

  const root = parseNode();
  return { id: treeIdx, root };
}

function evaluateTree(node, input) {
  let curr = node;
  while (curr && !curr.v) {
    curr = input[curr.f] <= curr.t ? curr.l : curr.r;
  }
  return curr.v;
}

function evaluateForest(trees, input) {
  let p0 = 0;
  let p1 = 0;
  for (let i = 0; i < trees.length; i++) {
    const leaf = evaluateTree(trees[i].root, input);
    p0 += leaf[0];
    p1 += leaf[1];
  }
  return [p0 * 0.02, p1 * 0.02];
}

function main() {
  console.log(`Reading model from: ${ML_MODEL_PATH}`);
  const source = fs.readFileSync(ML_MODEL_PATH, 'utf8');
  const lines = source.split(/\r?\n/);

  const featureSplitCounts = new Array(17).fill(0);
  const trees = [];

  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    const declMatch = trimmed.match(/^var\s+var(\d+);$/);
    if (declMatch) {
      const treeIdx = Number(declMatch[1]);
      const tree = parseTreeBlock(lines, i + 1, treeIdx, featureSplitCounts);
      trees.push(tree);
    }
  }

  if (trees.length !== 50) {
    throw new Error(`Expected 50 trees, but parsed ${trees.length}`);
  }

  // Self-test parity against original score(input) in VM sandbox
  const sandbox = {};
  vm.createContext(sandbox);
  vm.runInContext(source, sandbox);

  const testVectors = [
    [1, 19, 10, 1, 0, 0, 0, 0, 2, 0, 0, 1, 3.12, 3.85, 0, 0, 0], // benign https
    [0, 58, 29, 3, 2, 0, 1, 1, 4, 5, 0.086, 2, 4.35, 4.62, 0, 1, 1], // phishing
    [0, 32, 13, 3, 0, 0, 0, 0, 3, 10, 0.3125, 3, 3.1, 4.1, 1, 1, 0], // IP address
    [1, 120, 42, 4, 3, 1, 2, 3, 6, 12, 0.1, 3, 4.5, 4.9, 0, 1, 1], // high entropy
    [1, 15, 7, 1, 0, 0, 0, 0, 2, 0, 0, 1, 2.5, 3.2, 0, 0, 0] // short domain
  ];

  for (let i = 0; i < testVectors.length; i++) {
    const vec = testVectors[i];
    const expected = sandbox.score(vec);
    const actual = evaluateForest(trees, vec);
    const diff0 = Math.abs(expected[0] - actual[0]);
    const diff1 = Math.abs(expected[1] - actual[1]);
    if (diff0 > 1e-9 || diff1 > 1e-9) {
      throw new Error(`Parity check failed on vector ${i}: expected=${expected}, actual=${actual}`);
    }
  }

  fs.mkdirSync(path.dirname(OUTPUT_PATH), { recursive: true });
  const payload = {
    treeCount: trees.length,
    featureCount: 17,
    featureSplitCounts,
    trees
  };
  fs.writeFileSync(OUTPUT_PATH, JSON.stringify(payload), 'utf8');

  const sizeKb = (fs.statSync(OUTPUT_PATH).size / 1024).toFixed(1);
  console.log(`Success! Extracted ${trees.length} trees -> ${OUTPUT_PATH} (${sizeKb} KB)`);
  console.log(`Parity verified on ${testVectors.length} sample vectors (max diff < 1e-9).`);
}

main();
