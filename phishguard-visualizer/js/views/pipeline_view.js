/**
 * PhishGuard Visualizer — Phase 4: Multi-Layer Pipeline Simulator & Extension UI Replicas
 * Interactive URL/DOM playground + Animated 6-stage stepper + 360px Popup & Shadow DOM Overlay replicas
 */

import { AppState } from '../app.js';
import { PRESET_TEST_CASES, runPipeline, loadExtensionRules } from '../engine/pipeline_runner.js';

let selectedPresetId = 'typosquat_xyz';
let htmlSnippet = '<form action="https://harvest.top/collect"><input type="password"></form>';
let scanMode = 'step'; // 'step' | 'instant'
let showDomBox = false;
let revealedStageCount = 6;
let isScanning = false;
let scanTimer = null;
let sessionAllowedDomains = new Set();

const STAGE_LABELS = {
  id: [
    'Stage 1 · O(1) Whitelist & Blacklist Lookup',
    'Stage 2 · eTLD+1 & Typosquatting (>= 0.85)',
    'Stage 3 · Shannon Entropy & Risky TLD/Hosting',
    'Stage 4 · 17-Feature Extractor & DOM Inspection',
    'Stage 5 · Random Forest ML (50 Trees)',
    'Stage 6 · Composite Risk Score & Verdict'
  ],
  en: [
    'Stage 1 · O(1) Whitelist & Blacklist Lookup',
    'Stage 2 · eTLD+1 & Typosquatting (>= 0.85)',
    'Stage 3 · Shannon Entropy & Risky TLD/Hosting',
    'Stage 4 · 17-Feature Extractor & DOM Inspection',
    'Stage 5 · Random Forest ML (50 Trees)',
    'Stage 6 · Composite Risk Score & Verdict'
  ]
};

function getCopy(lang) {
  const isID = lang === 'id';
  return {
    urlPlaceholder: 'https://example.com',
    presetLabel: isID ? 'Contoh Kasus:' : 'Preset Case:',
    runBtn: isID ? 'Jalankan Scan' : 'Run Scan',
    domToggle: isID ? 'Sertakan HTML DOM Snippet' : 'Include HTML DOM Snippet',
    stepMode: isID ? 'Bertahap' : 'Step-by-Step',
    instantMode: isID ? 'Instan' : 'Instant',
    stepperTitle: isID ? 'Proses Scanning 6-Tahap' : '6-Stage Scanning Pipeline',
    popupTitle: isID ? 'Replika Popup Ekstensi (360px)' : 'Extension Popup Replica (360px)',
    overlayTitle: isID ? 'Preview Shadow DOM Blocking Overlay' : 'Shadow DOM Blocking Overlay Preview',
    overlaySafeMsg: isID
      ? 'Overlay pemblokiran tidak aktif karena Risk Score < 60. Uji URL phishing untuk melihat layar blokir Shadow DOM.'
      : 'Blocking overlay is inactive because Risk Score < 60. Test a phishing URL to preview the Shadow DOM warning screen.',
    inspectBtn: isID ? 'Lihat Kode Asli' : 'Inspect Source Code',
    whitelistBtn: isID ? 'Whitelist Domain Ini' : 'Whitelist This Domain',
    whitelistedBtn: isID ? 'Sudah di Whitelist ✓' : 'Whitelisted ✓',
    backSafety: isID ? 'Kembali ke Tempat Aman' : 'Back to Safety',
    proceedAnyway: isID ? 'Lanjutkan (Izinkan Sesi Ini)' : 'Proceed anyway (Not recommended)'
  };
}

function mapStatusBadge(status) {
  switch (status) {
    case 'SAFE_WHITELISTED':
      return { text: 'SAFE (WHITELISTED)', cls: 'badge-safe' };
    case 'SAFE':
      return { text: 'SAFE', cls: 'badge-safe' };
    case 'SUSPICIOUS':
      return { text: 'SUSPICIOUS', cls: 'badge-warn' };
    case 'THREAT_BLOCKED':
      return { text: 'THREAT BLOCKED', cls: 'badge-danger' };
    default:
      return { text: status, cls: '' };
  }
}

function mapStageBadge(st) {
  if (st === 'bypass' || st === 'safe' || st === 'pass') return 'badge-safe';
  if (st === 'warn') return 'badge-warn';
  if (st === 'danger') return 'badge-danger';
  return '';
}

async function executeScan(state) {
  if (scanTimer) {
    clearInterval(scanTimer);
    scanTimer = null;
  }

  const result = await runPipeline(state.currentUrl, showDomBox ? htmlSnippet : '', state.forestData);

  // Check simulated session allowlist
  if (sessionAllowedDomains.has(result.registrableDomain)) {
    result.status = 'SAFE_WHITELISTED';
    result.riskScore = 0;
    result.reasons = ['Diizinkan sementara untuk sesi ini (Session Allowlist)'];
  }

  AppState.lastPipelineResult = result;

  if (scanMode === 'instant') {
    revealedStageCount = 6;
    isScanning = false;
    renderPipelineView(AppState);
  } else {
    revealedStageCount = 1;
    isScanning = true;
    renderPipelineView(AppState);
    scanTimer = setInterval(() => {
      revealedStageCount++;
      if (revealedStageCount >= 6) {
        revealedStageCount = 6;
        isScanning = false;
        clearInterval(scanTimer);
        scanTimer = null;
      }
      renderPipelineView(AppState);
    }, 260);
  }
}

export async function renderPipelineView(state) {
  const mount = document.getElementById('mount-pipeline');
  if (!mount) return;

  if (!state.lastPipelineResult && !isScanning) {
    await executeScan(state);
    return;
  }

  const copy = getCopy(state.lang);
  const res = state.lastPipelineResult;
  const stageLabels = STAGE_LABELS[state.lang] || STAGE_LABELS.id;
  const badgeInfo = res ? mapStatusBadge(res.status) : { text: 'READY', cls: '' };

  mount.className = '';
  mount.innerHTML = `
    <!-- Input Control Bar -->
    <div class="card" style="margin-bottom:24px;">
      <div style="display:flex; flex-wrap:wrap; gap:12px; align-items:center; margin-bottom:14px;">
        <div style="flex:1; min-width:260px;">
          <input id="pipe-url-input" class="input" type="text" value="${state.currentUrl}" placeholder="${copy.urlPlaceholder}" />
        </div>
        <select id="pipe-preset-select" class="select" style="width:auto; min-width:230px;">
          ${PRESET_TEST_CASES.map(
            (p) => `<option value="${p.id}" ${p.id === selectedPresetId ? 'selected' : ''}>${state.lang === 'id' ? p.labelID : p.labelEN}</option>`
          ).join('')}
        </select>
        <div class="segmented-control">
          <button class="segmented-btn ${scanMode === 'step' ? 'is-active' : ''}" data-scan-mode="step">${copy.stepMode}</button>
          <button class="segmented-btn ${scanMode === 'instant' ? 'is-active' : ''}" data-scan-mode="instant">${copy.instantMode}</button>
        </div>
        <button id="pipe-run-btn" class="btn btn-primary">${copy.runBtn}</button>
      </div>

      <div style="display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:10px;">
        <label style="display:inline-flex; align-items:center; gap:8px; font-size:12px; color:var(--text-secondary); cursor:pointer;">
          <input id="pipe-dom-toggle" type="checkbox" ${showDomBox ? 'checked' : ''} />
          ${copy.domToggle}
        </label>
        <button class="btn btn-ghost btn-sm" data-inspect="pipeline_core">${copy.inspectBtn}</button>
      </div>

      ${
        showDomBox
          ? `<textarea id="pipe-html-input" class="textarea" rows="3" style="margin-top:12px;">${htmlSnippet}</textarea>`
          : ''
      }
    </div>

    <!-- Split: 6-Stage Stepper (Left) + Extension UI Replicas (Right) -->
    <div class="split-2">
      <!-- Left: 6-Stage Pipeline Stepper -->
      <div class="card">
        <h2 class="card-title" style="margin-bottom:14px;">${copy.stepperTitle}</h2>
        <div class="pipeline-stepper">
          ${(res ? res.stages : [])
            .map((st, idx) => {
              const visible = idx < revealedStageCount;
              return `
                <div class="pipeline-stage ${visible ? 'is-visible' : 'is-dimmed'}">
                  <div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">
                    <span style="font-size:13px; font-weight:600;">${stageLabels[idx] || `Stage ${st.id}`}</span>
                    <span class="badge ${visible ? mapStageBadge(st.status) : ''}">${visible ? st.status.toUpperCase() : 'PENDING'}</span>
                  </div>
                  <div class="mono" style="font-size:12px; color:var(--text-secondary); margin-top:6px;">
                    ${visible ? st.summary : '...'}
                  </div>
                  ${
                    state.mode === 'dev' && visible
                      ? `<div class="mono" style="font-size:11px; color:var(--text-muted); margin-top:4px;">exec: ${st.durationMs} ms</div>`
                      : ''
                  }
                </div>
              `;
            })
            .join('')}
        </div>
      </div>

      <!-- Right: Authentic 360px Popup Replica + Shadow DOM Overlay -->
      <div style="display:flex; flex-direction:column; gap:20px;">
        <div class="card">
          <h2 class="card-title" style="margin-bottom:14px;">${copy.popupTitle}</h2>
          <div class="popup-replica">
            <div class="popup-rep-header">
              <span style="font-weight:600; font-size:13px;">PhishGuard</span>
              <span class="badge badge-safe" style="font-size:10px;">ACTIVE</span>
            </div>
            <div class="popup-rep-body">
              <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:12px;">
                <span class="mono" style="font-size:13px; font-weight:600;">${res ? res.registrableDomain : '-'}</span>
                <span class="badge ${badgeInfo.cls}">${badgeInfo.text}</span>
              </div>

              <div class="popup-metrics-row">
                <div class="popup-metric-box">
                  <div class="popup-metric-label">Risk Score</div>
                  <div class="popup-metric-val mono">${res ? res.riskScore : 0} / 100</div>
                </div>
                <div class="popup-metric-box">
                  <div class="popup-metric-label">ML Confidence</div>
                  <div class="popup-metric-val mono">${
                    res && res.status === 'SAFE_WHITELISTED'
                      ? 'Bypassed'
                      : `${((res ? res.mlProbability : 0) * 100).toFixed(1)}%`
                  }</div>
                </div>
              </div>

              <div style="margin-top:12px;">
                <div style="font-size:11px; color:var(--text-muted); margin-bottom:6px;">Detection Breakdown</div>
                <ul class="popup-reasons">
                  ${(res ? res.reasons : []).map((r) => `<li>${r}</li>`).join('')}
                </ul>
              </div>

              <button id="popup-whitelist-btn" class="btn ${res && res.status === 'SAFE_WHITELISTED' ? 'btn-ghost' : 'btn-primary'}" style="width:100%; margin-top:14px;">
                ${res && res.status === 'SAFE_WHITELISTED' ? copy.whitelistedBtn : copy.whitelistBtn}
              </button>
            </div>
          </div>
        </div>

        <!-- Shadow DOM Overlay Preview -->
        <div class="card">
          <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:12px;">
            <h2 class="card-title" style="margin:0;">${copy.overlayTitle}</h2>
            <span class="mono" style="font-size:11px; color:var(--text-muted);">attachShadow({ mode: 'closed' })</span>
          </div>
          ${
            res && res.riskScore >= 60 && revealedStageCount >= 6
              ? `
                <div class="shadow-overlay-preview">
                  <div class="shadow-overlay-card">
                    <div class="badge badge-danger" style="margin-bottom:10px;">PhishGuard Security Alert: Threat Blocked</div>
                    <div class="mono" style="font-size:12px; color:var(--text-secondary); margin-bottom:10px;">
                      Risk Score: <strong>${res.riskScore}/100</strong> · ML: <strong>${(res.mlProbability * 100).toFixed(1)}%</strong>
                    </div>
                    <ul class="popup-reasons" style="margin-bottom:14px;">
                      ${res.reasons.map((r) => `<li>${r}</li>`).join('')}
                    </ul>
                    <div style="display:flex; gap:10px; flex-wrap:wrap;">
                      <button id="overlay-back-btn" class="btn btn-primary btn-sm">${copy.backSafety}</button>
                      <button id="overlay-proceed-btn" class="btn btn-ghost btn-sm">${copy.proceedAnyway}</button>
                    </div>
                  </div>
                </div>
              `
              : `<p class="card-desc">${copy.overlaySafeMsg}</p>`
          }
        </div>
      </div>
    </div>
  `;

  // Bind controls
  const urlInput = document.getElementById('pipe-url-input');
  urlInput?.addEventListener('change', (e) => {
    AppState.setState({ currentUrl: e.target.value });
  });

  document.getElementById('pipe-preset-select')?.addEventListener('change', (e) => {
    selectedPresetId = e.target.value;
    const preset = PRESET_TEST_CASES.find((p) => p.id === selectedPresetId);
    if (preset) {
      htmlSnippet = preset.html || '';
      showDomBox = Boolean(preset.html);
      AppState.currentUrl = preset.url;
      executeScan(AppState);
    }
  });

  document.querySelectorAll('[data-scan-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      scanMode = btn.getAttribute('data-scan-mode');
      renderPipelineView(AppState);
    });
  });

  document.getElementById('pipe-dom-toggle')?.addEventListener('change', (e) => {
    showDomBox = e.target.checked;
    renderPipelineView(AppState);
  });

  document.getElementById('pipe-html-input')?.addEventListener('input', (e) => {
    htmlSnippet = e.target.value;
  });

  document.getElementById('pipe-run-btn')?.addEventListener('click', () => {
    const val = document.getElementById('pipe-url-input')?.value || state.currentUrl;
    AppState.currentUrl = val;
    executeScan(AppState);
  });

  document.getElementById('popup-whitelist-btn')?.addEventListener('click', async () => {
    if (!res) return;
    const rules = await loadExtensionRules();
    rules.whitelistSet.add(res.registrableDomain.toLowerCase());
    await executeScan(AppState);
  });

  document.getElementById('overlay-back-btn')?.addEventListener('click', () => {
    AppState.currentUrl = 'https://google.com';
    selectedPresetId = 'whitelisted_klikbca';
    executeScan(AppState);
  });

  document.getElementById('overlay-proceed-btn')?.addEventListener('click', () => {
    if (res) {
      sessionAllowedDomains.add(res.registrableDomain);
      executeScan(AppState);
    }
  });

  mount.querySelectorAll('[data-inspect]').forEach((btn) => {
    btn.addEventListener('click', () => {
      window.dispatchEvent(new CustomEvent('phishguard:inspect', { detail: { key: btn.getAttribute('data-inspect') } }));
    });
  });
}
