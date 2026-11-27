/**
 * PhishGuard Visualizer — Phase 5: Random Forest ML Explorer
 * 50-Tree Ensemble Voting Matrix (10x5) + Interactive SVG Decision Tree Graph
 * with Active Path Highlighting + 17-Feature Importance Breakdown Bar
 */

import { AppState } from '../app.js';
import { extractFeatures17 } from '../engine/feature_extractor_17.js';
import { walkTree } from '../engine/pipeline_runner.js';

let selectedTreeIndex = 0;
let selectedNodeInfo = null;
let svgZoom = 1;

function getCopy(lang, mode) {
  const isID = lang === 'id';
  const isDev = mode === 'dev';
  return {
    urlLabel: isID ? 'URL yang Dievaluasi Model:' : 'URL Evaluated by Model:',
    evalBtn: isID ? 'Evaluasi Ulang' : 'Re-evaluate',
    matrixTitle: isID ? 'Matriks Voting Ensemble (50 Pohon Keputusan)' : 'Ensemble Voting Matrix (50 Decision Trees)',
    matrixSub: isDev
      ? 'Klik sel pohon (#0–#49) untuk membedah struktur AST dan jalur threshold aktifnya.'
      : 'Setiap kotak adalah 1 "juri" pohon keputusan. Klik kotak mana saja untuk melihat cara pohon itu mengambil keputusan.',
    aggLabel: isID ? 'Agregasi Akhir (Rata-rata 50 Pohon):' : 'Final Aggregation (50-Tree Average):',
    treeTitle: isID ? `Graf Pohon Keputusan — Tree #${selectedTreeIndex}` : `Decision Tree Graph — Tree #${selectedTreeIndex}`,
    treeHint: isID ? 'Jalur yang menyala adalah rute keputusan yang dilewati URL saat ini. Klik node untuk inspeksi.' : 'Highlighted path shows the exact route taken by the current URL. Click any node to inspect.',
    featTitle: isID ? 'Breakdown 17 Fitur & Signifikansi Global' : '17-Feature Values & Global Split Importance',
    featSub: isDev
      ? 'Nilai vektor input[0..16] saat ini dibandingkan dengan frekuensi split di seluruh 50 pohon (forest_trees.json).'
      : '17 ciri angka yang diekstrak dari URL saat ini dan seberapa sering model AI memakainya.',
    devNotice: isID
      ? 'Catatan Dev: phishguard-extension/core/feature_extractor.js saat ini mengembalikan 15 fitur, sedangkan core/ml_model.js (PhiUSIIL) menggunakan 17 fitur ini.'
      : 'Dev Note: phishguard-extension/core/feature_extractor.js currently returns 15 features, whereas core/ml_model.js (PhiUSIIL) expects these 17 features.',
    inspectBtn: isID ? 'Lihat Kode Asli' : 'Inspect Source Code',
    noForest: isID ? 'Data forest_trees.json belum dimuat (pastikan dijalankan melalui HTTP server).' : 'forest_trees.json not loaded yet (ensure page is served via HTTP server).'
  };
}

/**
 * Computes non-overlapping (x, y) coordinates for every node in a binary decision tree
 * using in-order leaf indexing.
 */
function layoutTree(root, activePathSet) {
  const nodes = [];
  const edges = [];
  let leafX = 0;
  const X_STEP = 136;
  const Y_STEP = 86;

  function traverse(node, depth, pathKey) {
    const isLeaf = Boolean(node.v);
    const isActive = activePathSet.has(pathKey);

    if (isLeaf) {
      const x = leafX * X_STEP + 80;
      const y = depth * Y_STEP + 48;
      leafX++;
      const item = { id: pathKey, x, y, depth, isLeaf: true, v: node.v, isActive };
      nodes.push(item);
      return item;
    }

    const leftChild = traverse(node.l, depth + 1, pathKey + 'L');
    const rightChild = traverse(node.r, depth + 1, pathKey + 'R');
    const x = (leftChild.x + rightChild.x) / 2;
    const y = depth * Y_STEP + 48;

    const item = {
      id: pathKey,
      x,
      y,
      depth,
      isLeaf: false,
      f: node.f,
      t: node.t,
      isActive
    };
    nodes.push(item);

    edges.push({
      from: item,
      to: leftChild,
      label: '<= TRUE',
      isActive: isActive && leftChild.isActive
    });
    edges.push({
      from: item,
      to: rightChild,
      label: '> FALSE',
      isActive: isActive && rightChild.isActive
    });

    return item;
  }

  traverse(root, 0, 'R');
  const maxX = Math.max(...nodes.map((n) => n.x)) + 90;
  const maxY = Math.max(...nodes.map((n) => n.y)) + 60;
  return { nodes, edges, width: maxX, height: maxY };
}

function buildActivePathSet(trace) {
  const set = new Set(['R']);
  let key = 'R';
  for (const step of trace.path) {
    key += step.direction === 'left' ? 'L' : 'R';
    set.add(key);
  }
  return set;
}

function renderTreeSvg(tree, trace, extracted, state) {
  const activeSet = buildActivePathSet(trace);
  const layout = layoutTree(tree.root, activeSet);
  const meta = extracted.metadata;

  const edgesSvg = layout.edges
    .map((e) => {
      const stroke = e.isActive ? '#fafafa' : '#27272a';
      const width = e.isActive ? 2.4 : 1.2;
      const midX = (e.from.x + e.to.x) / 2;
      const midY = (e.from.y + e.to.y) / 2;
      return `
        <line x1="${e.from.x}" y1="${e.from.y}" x2="${e.to.x}" y2="${e.to.y}" stroke="${stroke}" stroke-width="${width}" />
        ${e.isActive ? `<text x="${midX}" y="${midY - 4}" fill="#a1a1aa" font-size="9" font-family="JetBrains Mono, monospace" text-anchor="middle">${e.label}</text>` : ''}
      `;
    })
    .join('');

  const nodesSvg = layout.nodes
    .map((n) => {
      if (n.isLeaf) {
        const pPhish = n.v[1];
        const isPhish = pPhish >= 0.5;
        const fill = n.isActive ? (isPhish ? 'rgba(239,68,68,0.22)' : 'rgba(16,185,129,0.22)') : '#111114';
        const stroke = n.isActive ? (isPhish ? '#ef4444' : '#10b981') : '#27272a';
        const label = `P=${(pPhish * 100).toFixed(0)}%`;
        return `
          <g class="svg-tree-node" data-node-id="${n.id}" style="cursor:pointer;">
            <rect x="${n.x - 42}" y="${n.y - 16}" width="84" height="32" rx="16" fill="${fill}" stroke="${stroke}" stroke-width="${n.isActive ? 2 : 1}" />
            <text x="${n.x}" y="${n.y + 4}" fill="#fafafa" font-size="11" font-family="JetBrains Mono, monospace" text-anchor="middle">${label}</text>
          </g>
        `;
      }

      const featName = meta[n.f] ? meta[n.f].name : `f[${n.f}]`;
      const shortName = featName.length > 14 ? featName.slice(0, 13) + '…' : featName;
      const thrText = `<= ${Number(n.t.toFixed(3))}`;
      const fill = n.isActive ? '#18181b' : '#09090b';
      const stroke = n.isActive ? '#fafafa' : '#27272a';
      return `
        <g class="svg-tree-node" data-node-id="${n.id}" data-feat="${n.f}" data-thr="${n.t}" style="cursor:pointer;">
          <rect x="${n.x - 58}" y="${n.y - 20}" width="116" height="40" rx="6" fill="${fill}" stroke="${stroke}" stroke-width="${n.isActive ? 2 : 1}" />
          <text x="${n.x}" y="${n.y - 3}" fill="${n.isActive ? '#fafafa' : '#a1a1aa'}" font-size="10" font-family="JetBrains Mono, monospace" text-anchor="middle">${state.mode === 'dev' ? `in[${n.f}] ${shortName}` : shortName}</text>
          <text x="${n.x}" y="${n.y + 12}" fill="#71717a" font-size="10" font-family="JetBrains Mono, monospace" text-anchor="middle">${thrText}</text>
        </g>
      `;
    })
    .join('');

  return {
    svg: `
      <svg width="${Math.round(layout.width * svgZoom)}" height="${Math.round(layout.height * svgZoom)}" viewBox="0 0 ${layout.width} ${layout.height}" xmlns="http://www.w3.org/2000/svg">
        ${edgesSvg}
        ${nodesSvg}
      </svg>
    `,
    nodeCount: layout.nodes.length
  };
}

export function renderMlForestView(state) {
  const mount = document.getElementById('mount-ml_forest');
  if (!mount) return;

  const copy = getCopy(state.lang, state.mode);
  if (!state.forestData || !state.forestData.trees) {
    mount.className = 'card';
    mount.innerHTML = `<p class="card-desc">${copy.noForest}</p>`;
    return;
  }

  const extracted = extractFeatures17(state.currentUrl);
  const features = extracted.features;
  const realScore = typeof window.score === 'function' ? window.score(features) : [0.5, 0.5];
  const finalPhishProb = Array.isArray(realScore) ? realScore[1] : Number(realScore) || 0;

  const traces = state.forestData.trees.map((t) => ({
    id: t.id,
    ...walkTree(t.root, features)
  }));

  const selectedTree = state.forestData.trees[selectedTreeIndex] || state.forestData.trees[0];
  const selectedTrace = traces[selectedTreeIndex] || traces[0];
  const usedFeatureSet = new Set(selectedTrace.path.map((p) => p.featureIndex));
  const maxSplitCount = Math.max(...state.forestData.featureSplitCounts, 1);

  const treeRender = renderTreeSvg(selectedTree, selectedTrace, extracted, state);

  mount.className = '';
  mount.innerHTML = `
    <!-- Top URL Evaluation Bar -->
    <div class="card" style="margin-bottom:24px;">
      <div style="display:flex; flex-wrap:wrap; gap:12px; align-items:center;">
        <span style="font-size:12px; color:var(--text-secondary);">${copy.urlLabel}</span>
        <input id="ml-url-input" class="input" style="flex:1; min-width:260px;" type="text" value="${state.currentUrl}" />
        <button id="ml-eval-btn" class="btn btn-primary">${copy.evalBtn}</button>
        <button class="btn btn-ghost btn-sm" data-inspect="ml_model">${copy.inspectBtn}</button>
      </div>
    </div>

    <!-- 1. 50-Tree Ensemble Voting Matrix -->
    <div class="card" style="margin-bottom:24px;">
      <div style="display:flex; justify-content:space-between; align-items:flex-end; flex-wrap:wrap; gap:12px; margin-bottom:14px;">
        <div>
          <h2 class="card-title">${copy.matrixTitle}</h2>
          <p class="card-desc">${copy.matrixSub}</p>
        </div>
        <div class="badge ${finalPhishProb >= 0.7 ? 'badge-danger' : finalPhishProb >= 0.45 ? 'badge-warn' : 'badge-safe'}">
          ${copy.aggLabel} ${(finalPhishProb * 100).toFixed(2)}% Phishing
        </div>
      </div>

      <div class="voting-grid">
        ${traces
          .map((tr) => {
            const p = tr.leaf[1];
            const cls = p >= 0.6 ? 'is-phish' : p <= 0.4 ? 'is-benign' : 'is-neutral';
            const sel = tr.id === selectedTreeIndex ? 'is-selected' : '';
            return `
              <button class="vote-cell ${cls} ${sel}" data-tree-idx="${tr.id}">
                <span class="vote-id mono">#${tr.id}</span>
                <span class="vote-val mono">${(p * 100).toFixed(0)}%</span>
              </button>
            `;
          })
          .join('')}
      </div>
    </div>

    <!-- 2. Interactive SVG Decision Tree Graph -->
    <div class="card" style="margin-bottom:24px;">
      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:12px;">
        <div>
          <h2 class="card-title">${copy.treeTitle}</h2>
          <p class="card-desc">${copy.treeHint}</p>
        </div>
        <div style="display:flex; gap:8px; align-items:center;">
          <span class="mono" style="font-size:11px; color:var(--text-muted);">Nodes: ${treeRender.nodeCount} · Depth: ${selectedTrace.path.length}</span>
          <div class="segmented-control">
            <button class="segmented-btn ${svgZoom === 0.75 ? 'is-active' : ''}" data-zoom="0.75">75%</button>
            <button class="segmented-btn ${svgZoom === 1 ? 'is-active' : ''}" data-zoom="1">100%</button>
            <button class="segmented-btn ${svgZoom === 1.35 ? 'is-active' : ''}" data-zoom="1.35">135%</button>
          </div>
        </div>
      </div>

      <div class="svg-tree-viewport">
        ${treeRender.svg}
      </div>

      ${
        selectedNodeInfo
          ? `<div class="card-elevated mono" style="margin-top:12px; font-size:12px;">${selectedNodeInfo}</div>`
          : ''
      }
    </div>

    <!-- 3. 17-Feature Breakdown & Importance -->
    <div class="card">
      <h2 class="card-title">${copy.featTitle}</h2>
      <p class="card-desc" style="margin-bottom:16px;">${copy.featSub}</p>

      ${
        state.mode === 'dev'
          ? `<div class="badge badge-warn" style="margin-bottom:16px; border-radius:6px; padding:8px 12px; white-space:normal;">${copy.devNotice}</div>`
          : ''
      }

      <div class="feature-bars">
        ${extracted.metadata
          .map((m) => {
            const splits = state.forestData.featureSplitCounts[m.index] || 0;
            const pct = Math.round((splits / maxSplitCount) * 100);
            const inActivePath = usedFeatureSet.has(m.index);
            return `
              <div class="feature-bar-row ${inActivePath ? 'is-used' : ''}">
                <div class="feature-bar-label">
                  <span class="mono" style="font-size:12px; color:var(--text-primary);">[${m.index}] ${m.name}</span>
                  <span class="card-desc" style="font-size:11px;">${state.lang === 'id' ? m.descriptionID : m.descriptionEN}</span>
                </div>
                <div class="feature-bar-val mono">${m.value}</div>
                <div class="feature-bar-track">
                  <div class="feature-bar-fill" style="width:${pct}%"></div>
                </div>
                <div class="feature-bar-splits mono">${splits} splits</div>
              </div>
            `;
          })
          .join('')}
      </div>
    </div>
  `;

  // Bind URL re-eval
  document.getElementById('ml-eval-btn')?.addEventListener('click', () => {
    const val = document.getElementById('ml-url-input')?.value || state.currentUrl;
    selectedNodeInfo = null;
    AppState.setState({ currentUrl: val });
  });

  // Bind 50-tree cell selection
  mount.querySelectorAll('[data-tree-idx]').forEach((btn) => {
    btn.addEventListener('click', () => {
      selectedTreeIndex = Number(btn.getAttribute('data-tree-idx'));
      selectedNodeInfo = null;
      renderMlForestView(AppState);
    });
  });

  // Bind zoom buttons
  mount.querySelectorAll('[data-zoom]').forEach((btn) => {
    btn.addEventListener('click', () => {
      svgZoom = Number(btn.getAttribute('data-zoom'));
      renderMlForestView(AppState);
    });
  });

  // Bind SVG node click inspection
  mount.querySelectorAll('.svg-tree-node').forEach((g) => {
    g.addEventListener('click', () => {
      const feat = g.getAttribute('data-feat');
      const thr = g.getAttribute('data-thr');
      if (feat !== null) {
        const idx = Number(feat);
        const m = extracted.metadata[idx];
        selectedNodeInfo = `Split Node: input[${idx}] (${m.name}) = ${m.value} | Threshold <= ${thr} -> ${m.value <= Number(thr) ? 'TRUE (Left)' : 'FALSE (Right)'}`;
      } else {
        selectedNodeInfo = `Leaf Node selected on Tree #${selectedTreeIndex}`;
      }
      renderMlForestView(AppState);
    });
  });

  mount.querySelectorAll('[data-inspect]').forEach((btn) => {
    btn.addEventListener('click', () => {
      window.dispatchEvent(new CustomEvent('phishguard:inspect', { detail: { key: btn.getAttribute('data-inspect') } }));
    });
  });
}
