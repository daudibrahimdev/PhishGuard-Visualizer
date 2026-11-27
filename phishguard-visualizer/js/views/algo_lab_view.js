/**
 * PhishGuard Visualizer — Phase 6: Interactive Algorithm Lab
 * Lab A: Levenshtein Distance 2D DP Matrix + Normalized Similarity (>= 0.85)
 * Lab B: Shannon Entropy H(X) Calculator + Character Frequency Distribution
 * Lab C: Punycode/Homograph Normalizer & eTLD+1 Parser
 */

import { AppState } from '../app.js';

let activeLab = 'levenshtein'; // 'levenshtein' | 'entropy' | 'homograph'
let levStr1 = 'tokopedla.com';
let levStr2 = 'tokopedia.com';
let levThreshold = 0.85;
let entropyInput = 'x8k2m9q7z1p4.xyz';
let homoInput = 'login.promo.k1ikbc@.co.id';

function computeLevenshteinDP(s1, s2) {
  const m = s1.length;
  const n = s2.length;
  const dp = Array.from({ length: m + 1 }, () => new Array(n + 1).fill(0));

  for (let i = 0; i <= m; i++) dp[i][0] = i;
  for (let j = 0; j <= n; j++) dp[0][j] = j;

  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = s1[i - 1] === s2[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(
        dp[i - 1][j] + 1,      // deletion
        dp[i][j - 1] + 1,      // insertion
        dp[i - 1][j - 1] + cost // substitution / match
      );
    }
  }

  // Backtrace optimal path
  const pathCells = new Set();
  let i = m;
  let j = n;
  pathCells.add(`${i},${j}`);
  while (i > 0 || j > 0) {
    if (i > 0 && j > 0) {
      const cost = s1[i - 1] === s2[j - 1] ? 0 : 1;
      if (dp[i][j] === dp[i - 1][j - 1] + cost) {
        i--;
        j--;
        pathCells.add(`${i},${j}`);
        continue;
      }
    }
    if (i > 0 && dp[i][j] === dp[i - 1][j] + 1) {
      i--;
    } else if (j > 0) {
      j--;
    }
    pathCells.add(`${i},${j}`);
  }

  const dist = dp[m][n];
  const maxLen = Math.max(m, n, 1);
  const similarity = 1 - dist / maxLen;
  return { dp, pathCells, dist, similarity };
}

function computeEntropyDetails(str) {
  if (!str) return { total: 0, rows: [] };
  const len = str.length;
  const freq = {};
  for (const ch of str) {
    freq[ch] = (freq[ch] || 0) + 1;
  }
  let total = 0;
  const rows = Object.entries(freq)
    .map(([ch, count]) => {
      const p = count / len;
      const contrib = -p * Math.log2(p);
      total += contrib;
      return { ch, count, p, contrib };
    })
    .sort((a, b) => b.count - a.count);
  return { total, rows };
}

function parseSegments(hostname) {
  const utils = window.PhishGuardUtils;
  const clean = (hostname || '').toLowerCase().trim().replace(/^https?:\/\//, '').split('/')[0].split(':')[0];
  const reg = utils ? utils.getRegistrableDomain(clean) : clean;
  if (!clean || !reg) return { subdomain: '', brand: clean, etld: '' };

  const sub = clean.length > reg.length && clean.endsWith('.' + reg)
    ? clean.slice(0, -(reg.length + 1))
    : '';
  const regParts = reg.split('.');
  const brand = regParts[0] || '';
  const etld = regParts.slice(1).join('.');
  return { clean, reg, subdomain: sub, brand, etld };
}

function renderLabA(state) {
  const isID = state.lang === 'id';
  const s1 = levStr1.slice(0, 20);
  const s2 = levStr2.slice(0, 20);
  const { dp, pathCells, dist, similarity } = computeLevenshteinDP(s1, s2);
  const isCaught = similarity >= levThreshold && similarity < 1.0;

  return `
    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:12px; margin-bottom:16px;">
        <div>
          <h2 class="card-title">${isID ? 'Matriks Levenshtein Distance & Similarity Ratio' : 'Levenshtein Distance Matrix & Similarity Ratio'}</h2>
          <p class="card-desc">${isID ? 'Mengukur jarak edit minimum (sisip, hapus, ganti) untuk menangkap domain tiruan tanpa salah tangkap domain pendek.' : 'Measures minimum edit distance to catch typosquatting while avoiding false positives on short domains.'}</p>
        </div>
        <button class="btn btn-ghost btn-sm" data-inspect="utils_algo">${isID ? 'Lihat Kode Asli' : 'Inspect Source Code'}</button>
      </div>

      <div style="display:flex; flex-wrap:wrap; gap:12px; margin-bottom:14px;">
        <div style="flex:1; min-width:180px;">
          <label class="mono" style="font-size:11px; color:var(--text-muted);">String 1 (Visited Domain)</label>
          <input id="lev-s1" class="input" type="text" value="${levStr1}" />
        </div>
        <div style="flex:1; min-width:180px;">
          <label class="mono" style="font-size:11px; color:var(--text-muted);">String 2 (Whitelist Target)</label>
          <input id="lev-s2" class="input" type="text" value="${levStr2}" />
        </div>
      </div>

      <div style="display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin-bottom:18px;">
        <button class="btn btn-ghost btn-sm" data-lev-preset="tokopedla.com|tokopedia.com">tokopedla.com vs tokopedia.com</button>
        <button class="btn btn-ghost btn-sm" data-lev-preset="sana.id|dana.id">sana.id vs dana.id</button>
        <button class="btn btn-ghost btn-sm" data-lev-preset="dana|sana">dana vs sana (0.75)</button>
        <button class="btn btn-ghost btn-sm" data-lev-preset="klikbc4.com|klikbca.com">klikbc4.com vs klikbca.com</button>
      </div>

      <div class="split-sidebar" style="gap:20px;">
        <div class="card-elevated">
          <div class="mono" style="font-size:12px; margin-bottom:10px;">
            Edit Distance: <strong>${dist}</strong><br/>
            Similarity: <strong>${similarity.toFixed(4)}</strong> (${(similarity * 100).toFixed(1)}%)
          </div>
          <label class="mono" style="font-size:11px; color:var(--text-muted);">Threshold: >= ${levThreshold.toFixed(2)}</label>
          <input id="lev-slider" type="range" min="0.50" max="0.95" step="0.01" value="${levThreshold}" style="width:100%; margin:8px 0 12px;" />
          <div class="badge ${similarity === 1 ? 'badge-safe' : isCaught ? 'badge-danger' : 'badge-safe'}">
            ${similarity === 1 ? 'EXACT MATCH (SAFE)' : isCaught ? 'TYPOSQUATTING CAUGHT' : 'BELOW THRESHOLD (IGNORED)'}
          </div>
        </div>

        <div style="overflow:auto;">
          <table class="dp-table mono">
            <thead>
              <tr>
                <th></th>
                <th>ε</th>
                ${[...s2].map((c) => `<th>${c}</th>`).join('')}
              </tr>
            </thead>
            <tbody>
              ${dp
                .map(
                  (row, i) => `
                  <tr>
                    <th>${i === 0 ? 'ε' : s1[i - 1]}</th>
                    ${row
                      .map((val, j) => `<td class="${pathCells.has(`${i},${j}`) ? 'is-path' : ''}">${val}</td>`)
                      .join('')}
                  </tr>
                `
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

function renderLabB(state) {
  const isID = state.lang === 'id';
  const { total, rows } = computeEntropyDetails(entropyInput);
  const maxP = Math.max(...rows.map((r) => r.p), 0.01);
  const isHigh = total > 3.9;

  return `
    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:12px; margin-bottom:16px;">
        <div>
          <h2 class="card-title">${isID ? 'Kalkulator Shannon Entropy H(X)' : 'Shannon Entropy H(X) Calculator'}</h2>
          <p class="card-desc">${isID ? 'Mengukur tingkat keacakan karakter pada URL atau hostname untuk mendeteksi domain acak (DGA).' : 'Measures character randomness in URLs or hostnames to detect DGA / obfuscated links.'}</p>
        </div>
        <button class="btn btn-ghost btn-sm" data-inspect="feature_17">${isID ? 'Lihat Kode Asli' : 'Inspect Source Code'}</button>
      </div>

      <div style="display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-bottom:16px;">
        <input id="ent-input" class="input" style="flex:1; min-width:240px;" type="text" value="${entropyInput}" />
        <button class="btn btn-ghost btn-sm" data-ent-preset="klikbca.com">klikbca.com</button>
        <button class="btn btn-ghost btn-sm" data-ent-preset="x8k2m9q7z1p4.xyz">x8k2m9q7z1p4.xyz</button>
        <div class="badge ${isHigh ? 'badge-warn' : 'badge-safe'}">H(X) = ${total.toFixed(4)} bits</div>
      </div>

      <div class="split-2">
        <div class="card-elevated">
          <div class="mono" style="font-size:12px; margin-bottom:10px;">${isID ? 'Distribusi Frekuensi Karakter p(xi)' : 'Character Frequency p(xi)'}</div>
          <div style="display:flex; flex-direction:column; gap:6px;">
            ${rows
              .slice(0, 14)
              .map(
                (r) => `
                <div style="display:grid; grid-template-columns: 34px 1fr 74px; align-items:center; gap:8px;">
                  <span class="mono" style="font-size:12px;">'${r.ch}'</span>
                  <div class="feature-bar-track"><div class="feature-bar-fill" style="width:${Math.round((r.p / maxP) * 100)}%"></div></div>
                  <span class="mono" style="font-size:11px; color:var(--text-secondary); text-align:right;">${r.count} (${(r.p * 100).toFixed(0)}%)</span>
                </div>
              `
              )
              .join('')}
          </div>
        </div>

        <div class="card-elevated" style="overflow:auto;">
          <div class="mono" style="font-size:12px; margin-bottom:10px;">-p(xi) · log2(p(xi))</div>
          <table class="dp-table mono" style="width:100%;">
            <thead>
              <tr><th>Char</th><th>Count</th><th>p(xi)</th><th>-p·log2(p)</th></tr>
            </thead>
            <tbody>
              ${rows
                .slice(0, 12)
                .map(
                  (r) => `<tr><td>'${r.ch}'</td><td>${r.count}</td><td>${r.p.toFixed(3)}</td><td>${r.contrib.toFixed(4)}</td></tr>`
                )
                .join('')}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  `;
}

function renderLabC(state) {
  const isID = state.lang === 'id';
  const utils = window.PhishGuardUtils;
  const seg = parseSegments(homoInput);
  const norm = utils ? utils.normalizeDomain(seg.reg) : { normalized: seg.reg, isPunycode: false };

  return `
    <div class="card">
      <div style="display:flex; justify-content:space-between; align-items:flex-start; flex-wrap:wrap; gap:12px; margin-bottom:16px;">
        <div>
          <h2 class="card-title">${isID ? 'Normalizer Homograph, Punycode & Parser eTLD+1' : 'Homograph, Punycode Normalizer & eTLD+1 Parser'}</h2>
          <p class="card-desc">${isID ? 'Mengubah karakter pengecoh visual (0→o, 1/l→i, vv→w, rn→m, @→a) dan memisahkan subdomain dari domain utama multi-part ccTLD.' : 'Normalizes visual lookalikes (0→o, 1/l→i, vv→w, rn→m, @→a) and extracts registrable eTLD+1 across multi-part ccTLDs.'}</p>
        </div>
        <button class="btn btn-ghost btn-sm" data-inspect="utils_algo">${isID ? 'Lihat Kode Asli' : 'Inspect Source Code'}</button>
      </div>

      <div style="display:flex; flex-wrap:wrap; gap:10px; align-items:center; margin-bottom:18px;">
        <input id="homo-input" class="input" style="flex:1; min-width:260px;" type="text" value="${homoInput}" />
        <button class="btn btn-ghost btn-sm" data-homo-preset="login.promo.k1ikbc@.co.id">k1ikbc@.co.id</button>
        <button class="btn btn-ghost btn-sm" data-homo-preset="secure.rnicrosoft-login.com">rnicrosoft</button>
        <button class="btn btn-ghost btn-sm" data-homo-preset="xn--pple-43d.com">xn--pple-43d.com</button>
      </div>

      <div class="split-2">
        <div class="card-elevated">
          <div class="mono" style="font-size:11px; color:var(--text-muted); margin-bottom:10px;">eTLD+1 Segment Breakdown</div>
          <div style="display:flex; flex-wrap:wrap; gap:8px; align-items:center;">
            <div class="seg-box"><span class="seg-lbl">Subdomain</span><span class="mono">${seg.subdomain || '(none)'}</span></div>
            <div class="seg-box is-highlight"><span class="seg-lbl">Brand</span><span class="mono">${seg.brand}</span></div>
            <div class="seg-box is-highlight"><span class="seg-lbl">eTLD</span><span class="mono">.${seg.etld}</span></div>
          </div>
          <div class="mono" style="font-size:12px; margin-top:12px;">Registrable Domain (eTLD+1): <strong>${seg.reg}</strong></div>
        </div>

        <div class="card-elevated">
          <div class="mono" style="font-size:11px; color:var(--text-muted); margin-bottom:10px;">Homograph & Punycode Output</div>
          <div class="mono" style="font-size:13px; margin-bottom:8px;">Raw eTLD+1: <span style="color:var(--text-secondary);">${seg.reg}</span></div>
          <div class="mono" style="font-size:14px; margin-bottom:10px;">Normalized: <strong style="color:var(--accent-safe);">${norm.normalized}</strong></div>
          <span class="badge ${norm.isPunycode ? 'badge-danger' : 'badge-safe'}">
            ${norm.isPunycode ? 'PUNYCODE (xn--) DETECTED' : 'NO PUNYCODE PREFIX'}
          </span>
        </div>
      </div>
    </div>
  `;
}

export function renderAlgoLabView(state) {
  const mount = document.getElementById('mount-algo_lab');
  if (!mount) return;
  const isID = state.lang === 'id';

  mount.className = '';
  mount.innerHTML = `
    <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:20px;">
      <button class="btn ${activeLab === 'levenshtein' ? 'btn-primary' : 'btn-ghost'}" data-lab="levenshtein">
        ${isID ? '1. Levenshtein & Similarity' : '1. Levenshtein & Similarity'}
      </button>
      <button class="btn ${activeLab === 'entropy' ? 'btn-primary' : 'btn-ghost'}" data-lab="entropy">
        ${isID ? '2. Shannon Entropy' : '2. Shannon Entropy'}
      </button>
      <button class="btn ${activeLab === 'homograph' ? 'btn-primary' : 'btn-ghost'}" data-lab="homograph">
        ${isID ? '3. Homograph & eTLD+1' : '3. Homograph & eTLD+1'}
      </button>
    </div>

    ${activeLab === 'levenshtein' ? renderLabA(state) : activeLab === 'entropy' ? renderLabB(state) : renderLabC(state)}
  `;

  mount.querySelectorAll('[data-lab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeLab = btn.getAttribute('data-lab');
      renderAlgoLabView(AppState);
    });
  });

  // Lab A bindings
  document.getElementById('lev-s1')?.addEventListener('input', (e) => {
    levStr1 = e.target.value;
    renderAlgoLabView(AppState);
  });
  document.getElementById('lev-s2')?.addEventListener('input', (e) => {
    levStr2 = e.target.value;
    renderAlgoLabView(AppState);
  });
  document.getElementById('lev-slider')?.addEventListener('input', (e) => {
    levThreshold = Number(e.target.value);
    renderAlgoLabView(AppState);
  });
  mount.querySelectorAll('[data-lev-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      const [a, b] = btn.getAttribute('data-lev-preset').split('|');
      levStr1 = a;
      levStr2 = b;
      renderAlgoLabView(AppState);
    });
  });

  // Lab B bindings
  document.getElementById('ent-input')?.addEventListener('input', (e) => {
    entropyInput = e.target.value;
    renderAlgoLabView(AppState);
  });
  mount.querySelectorAll('[data-ent-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      entropyInput = btn.getAttribute('data-ent-preset');
      renderAlgoLabView(AppState);
    });
  });

  // Lab C bindings
  document.getElementById('homo-input')?.addEventListener('input', (e) => {
    homoInput = e.target.value;
    renderAlgoLabView(AppState);
  });
  mount.querySelectorAll('[data-homo-preset]').forEach((btn) => {
    btn.addEventListener('click', () => {
      homoInput = btn.getAttribute('data-homo-preset');
      renderAlgoLabView(AppState);
    });
  });

  mount.querySelectorAll('[data-inspect]').forEach((btn) => {
    btn.addEventListener('click', () => {
      window.dispatchEvent(new CustomEvent('phishguard:inspect', { detail: { key: btn.getAttribute('data-inspect') } }));
    });
  });
}
