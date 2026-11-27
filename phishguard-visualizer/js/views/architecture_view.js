/**
 * PhishGuard Visualizer — Phase 3: Architecture & Request Lifecycle View
 * Scrollytelling 5-step Chrome MV3 walkthrough + Sticky Interactive Runtime Diagram
 * + 3 Interactive Browser Event Simulators (Download, Notification, DOM Injection)
 */

import { AppState } from '../app.js';

const STEPS = [
  {
    id: 1,
    activeLayer: 'browser',
    channel: 'webNavigation.onCommitted',
    titleID: '1. Pengguna Membuka URL',
    titleEN: '1. User Navigates to URL',
    presID: 'Saat pengguna mengetik alamat web atau mengklik tautan, browser mulai memuat halaman. Di titik paling awal ini, PhishGuard bersiap sebelum skrip halaman sempat berjalan.',
    presEN: 'When a user types a URL or clicks a link, the browser starts loading the page. At this earliest moment, PhishGuard prepares before any webpage script can execute.',
    devID: 'Browser memicu navigasi (document_start). Chrome menyuntikkan content_main.js ke world: "MAIN" terlebih dahulu sebelum parser HTML mengeksekusi script halaman.',
    devEN: 'Browser triggers navigation (document_start). Chrome injects content_main.js into world: "MAIN" before the HTML parser executes any page scripts.',
    payload: {
      event: 'chrome.webNavigation.onCommitted',
      tabId: 104,
      url: 'https://klikbc4-login.xyz/verify',
      runAt: 'document_start'
    }
  },
  {
    id: 2,
    activeLayer: 'main',
    channel: 'window.postMessage (MAIN -> ISOLATED)',
    titleID: '2. Pencegat API di Halaman (Main World)',
    titleEN: '2. Page API Interception (Main World)',
    presID: 'Lapisan pertama ini bertindak sebagai "penjaga pintu depan". Jika situs mencurigakan mencoba memunculkan pop-up izin notifikasi spam, sistem langsung menolaknya secara diam-diam.',
    presEN: 'This first layer acts as a front-door guard. If an untrusted site tries to spam notification permission prompts, it silently denies the request.',
    devID: 'content_main.js membungkus Notification.requestPermission & getter Notification.permission. Pada domain non-whitelist, ia mengembalikan "denied" dan mengirim postMessage({ type: "NOTIFICATION_BLOCKED" }).',
    devEN: 'content_main.js overrides Notification.requestPermission & Notification.permission getter. On non-whitelisted origins, it returns "denied" and posts postMessage({ type: "NOTIFICATION_BLOCKED" }).',
    payload: {
      source: 'PHISHGUARD_MAIN',
      type: 'NOTIFICATION_BLOCKED',
      payload: { hostname: 'klikbc4-login.xyz' }
    }
  },
  {
    id: 3,
    activeLayer: 'isolated',
    channel: 'chrome.runtime.sendMessage (ISOLATED -> SW)',
    titleID: '3. Analisis URL, Heuristik & ML (Isolated World)',
    titleEN: '3. URL, Heuristic & ML Analysis (Isolated World)',
    presID: 'Setelah halaman selesai dimuat, ruang analisis terpisah memeriksa alamat situs, kemiripan merek (typosquatting), kolom password, dan menjalankan model AI 50 pohon keputusan secara lokal.',
    presEN: 'Once the page loads, an isolated analyzer checks the domain, brand lookalikes (typosquatting), password forms, and runs the 50-tree AI model 100% locally.',
    devID: 'Pada document_idle, content_isolated.js menjalankan core/utils.js + core/feature_extractor.js + core/ml_model.js (score(input)). Jika riskScore >= 60, ia menyuntikkan overlay via attachShadow({ mode: "closed" }).',
    devEN: 'At document_idle, content_isolated.js runs core/utils.js + core/feature_extractor.js + core/ml_model.js (score(input)). If riskScore >= 60, it injects a closed Shadow DOM overlay.',
    payload: {
      type: 'UPDATE_TAB_TELEMETRY',
      payload: {
        registrableDomain: 'klikbc4-login.xyz',
        status: 'THREAT_BLOCKED',
        threatType: 'HYBRID_THREAT',
        riskScore: 85,
        mlProbability: 0.942
      }
    }
  },
  {
    id: 4,
    activeLayer: 'sw',
    channel: 'chrome.downloads.onCreated & flaggedTabs Map',
    titleID: '4. Pusat Kontrol & Pencegat Unduhan (Service Worker)',
    titleEN: '4. Central State & Download Guard (Service Worker)',
    presID: 'Otak pusat PhishGuard mencatat status keamanan setiap tab yang terbuka. Jika tab berbahaya mencoba mengunduh file berisiko (seperti .exe atau .apk), unduhan langsung dibatalkan otomatis.',
    presEN: 'PhishGuard’s central brain tracks the safety state of every open tab. If a flagged tab attempts a risky download (.exe, .apk), the download is cancelled automatically.',
    devID: 'background/service_worker.js menerima REPORT_THREAT, menyimpan tabId ke Map flaggedTabs, dan memantau chrome.downloads.onCreated (Rule A: ekstensi berisiko, Rule B: HTML Smuggling blob:/data:).',
    devEN: 'background/service_worker.js receives REPORT_THREAT, stores tabId in flaggedTabs Map, and enforces chrome.downloads.onCreated (Rule A: risky extensions, Rule B: HTML Smuggling blob:/data:).',
    payload: {
      type: 'REPORT_THREAT',
      tabId: 104,
      flaggedTabsSize: 1,
      action: 'chrome.downloads.cancel(downloadItem.id)'
    }
  },
  {
    id: 5,
    activeLayer: 'popup',
    channel: 'GET_CURRENT_TAB_STATUS',
    titleID: '5. Dasbor Toolbar Pengguna (Popup UI)',
    titleEN: '5. User Toolbar Dashboard (Popup UI)',
    presID: 'Saat pengguna mengklik ikon PhishGuard di pojok browser, popup menampilkan ringkasan skor risiko, alasan deteksi, serta tombol untuk mempercayai situs (Whitelist).',
    presEN: 'When the user clicks the PhishGuard toolbar icon, the popup displays the live risk score, detection reasons, and a quick button to trust (Whitelist) the site.',
    devID: 'ui/popup.js mengirim chrome.runtime.sendMessage({ type: "GET_CURRENT_TAB_STATUS" }) ke service_worker.js dan merender telemetry tab aktif + statistik global.',
    devEN: 'ui/popup.js sends chrome.runtime.sendMessage({ type: "GET_CURRENT_TAB_STATUS" }) to service_worker.js and renders active tab telemetry + lifetime counters.',
    payload: {
      type: 'GET_CURRENT_TAB_STATUS',
      response: {
        status: 'THREAT_BLOCKED',
        blockedPages: 12,
        blockedDownloads: 3,
        blockedNotifications: 27
      }
    }
  }
];

let activeStepId = 1;
let simStats = { downloads: 0, notifications: 0, domBlocks: 0 };
let simLogs = [];

function getCopy(lang, mode) {
  const isID = lang === 'id';
  const isDev = mode === 'dev';
  return {
    stepsHeader: isID ? 'Alur Eksekusi Chrome MV3' : 'Chrome MV3 Execution Flow',
    diagramHeader: isID ? 'Diagram Runtime Interaktif' : 'Interactive Runtime Diagram',
    simHeader: isID ? 'Simulator Event Browser' : 'Browser Event Simulators',
    simSub: isID
      ? 'Picu skenario ancaman nyata untuk melihat bagaimana lapisan PhishGuard mencegatnya.'
      : 'Trigger real threat scenarios to watch how PhishGuard layers intercept them.',
    btnDownload: isID ? 'Simulasi Download .exe' : 'Simulate .exe Download',
    btnNotif: isID ? 'Simulasi Fake Notification' : 'Simulate Fake Notification',
    btnDom: isID ? 'Simulasi DOM Login Injection' : 'Simulate DOM Login Injection',
    logEmpty: isID ? 'Klik salah satu tombol simulator di atas untuk melihat log intersepsi.' : 'Click any simulator button above to see interception logs.',
    inspectBtn: isID ? 'Lihat Kode Asli' : 'Inspect Source Code',
    payloadLabel: isDev ? 'Kontrak Pesan Runtime (JSON):' : 'Ringkasan Aktivitas:'
  };
}

function addSimLog(type, title, detail) {
  const time = new Date().toLocaleTimeString('en-GB', { hour12: false });
  simLogs.unshift({ time, type, title, detail });
  if (simLogs.length > 6) simLogs.pop();
}

function renderDiagram(step, state) {
  const isDev = state.mode === 'dev';
  const layers = [
    { key: 'browser', label: 'Browser Navigation', sub: isDev ? 'webNavigation / document_start' : 'Tab & URL Loader' },
    { key: 'main', label: 'content_main.js', sub: isDev ? 'world: "MAIN" · Notification Override' : 'Front-Door API Guard' },
    { key: 'isolated', label: 'content_isolated.js', sub: isDev ? 'world: "ISOLATED" · ML + Shadow DOM' : 'Analyzer & Warning Screen' },
    { key: 'sw', label: 'service_worker.js', sub: isDev ? 'Background · flaggedTabs & Downloads' : 'Central Brain & Download Guard' },
    { key: 'popup', label: 'ui/popup.js', sub: isDev ? 'Extension Action · 360px Dashboard' : 'Toolbar Security Card' }
  ];

  return `
    <div class="mv3-diagram">
      ${layers
        .map((l, idx) => {
          const isActive = step.activeLayer === l.key;
          return `
            <div class="mv3-node ${isActive ? 'is-active' : ''}">
              <div class="mv3-node-main">
                <span class="mv3-node-title">${l.label}</span>
                <span class="mv3-node-sub mono">${l.sub}</span>
              </div>
              <span class="badge ${isActive ? 'badge-safe' : ''}">${isActive ? 'ACTIVE' : 'IDLE'}</span>
            </div>
            ${idx < layers.length - 1 ? `<div class="mv3-arrow ${isActive ? 'is-active' : ''}">↓ <span class="mono">${isActive ? step.channel : ''}</span></div>` : ''}
          `;
        })
        .join('')}
    </div>

    <div class="card-elevated" style="margin-top: 16px;">
      <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:8px;">
        <span class="mono" style="font-size:11px; color:var(--text-muted);">${getCopy(state.lang, state.mode).payloadLabel}</span>
        <button class="btn btn-ghost btn-sm" data-inspect="mv3_arch">${getCopy(state.lang, state.mode).inspectBtn}</button>
      </div>
      <pre class="code-pre" style="font-size:11px; padding:12px;">${JSON.stringify(step.payload, null, 2)}</pre>
    </div>
  `;
}

export function renderArchitectureView(state) {
  const mount = document.getElementById('mount-architecture');
  if (!mount) return;

  const isID = state.lang === 'id';
  const isDev = state.mode === 'dev';
  const copy = getCopy(state.lang, state.mode);
  const activeStep = STEPS.find((s) => s.id === activeStepId) || STEPS[0];

  mount.className = '';
  mount.innerHTML = `
    <div class="scrolly-layout">
      <!-- Left: Narrative Scrollytelling Steps -->
      <div>
        <h2 class="card-title" style="margin-bottom:14px;">${copy.stepsHeader}</h2>
        <div class="scrolly-steps">
          ${STEPS.map((s) => {
            const title = isID ? s.titleID : s.titleEN;
            const desc = isDev ? (isID ? s.devID : s.devEN) : (isID ? s.presID : s.presEN);
            const active = s.id === activeStepId;
            return `
              <button class="scrolly-step-card ${active ? 'is-active' : ''}" data-step-id="${s.id}">
                <div class="scrolly-step-title">${title}</div>
                <p class="scrolly-step-desc">${desc}</p>
              </button>
            `;
          }).join('')}
        </div>
      </div>

      <!-- Right: Sticky Interactive MV3 Diagram -->
      <div class="scrolly-sticky">
        <div class="card">
          <h2 class="card-title" style="margin-bottom:14px;">${copy.diagramHeader}</h2>
          ${renderDiagram(activeStep, state)}
        </div>
      </div>
    </div>

    <!-- Bottom: 3 Interactive Browser Event Simulators -->
    <div class="card" style="margin-top: 28px;">
      <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:flex-end; gap:16px; margin-bottom:18px;">
        <div>
          <h2 class="card-title">${copy.simHeader}</h2>
          <p class="card-desc">${copy.simSub}</p>
        </div>
        <div style="display:flex; gap:10px;">
          <span class="badge">Downloads Stopped: <strong id="sim-dl-count">${simStats.downloads}</strong></span>
          <span class="badge">Notif Blocked: <strong id="sim-notif-count">${simStats.notifications}</strong></span>
          <span class="badge">DOM Blocks: <strong id="sim-dom-count">${simStats.domBlocks}</strong></span>
        </div>
      </div>

      <div style="display:flex; flex-wrap:wrap; gap:10px; margin-bottom:16px;">
        <button class="btn" id="sim-btn-download">${copy.btnDownload}</button>
        <button class="btn" id="sim-btn-notif">${copy.btnNotif}</button>
        <button class="btn" id="sim-btn-dom">${copy.btnDom}</button>
      </div>

      <div class="sim-log-box">
        ${
          simLogs.length === 0
            ? `<div class="card-desc" style="padding:12px;">${copy.logEmpty}</div>`
            : simLogs
                .map(
                  (log) => `
                  <div class="sim-log-item">
                    <span class="mono" style="color:var(--text-muted);">[${log.time}]</span>
                    <span class="badge badge-${log.type}">${log.title}</span>
                    <span class="mono" style="font-size:12px; color:var(--text-secondary);">${log.detail}</span>
                  </div>
                `
                )
                .join('')
        }
      </div>
    </div>
  `;

  // Bind step selection
  mount.querySelectorAll('[data-step-id]').forEach((btn) => {
    btn.addEventListener('click', () => {
      activeStepId = Number(btn.getAttribute('data-step-id'));
      renderArchitectureView(AppState);
    });
  });

  // Bind 3 event simulators
  document.getElementById('sim-btn-download')?.addEventListener('click', () => {
    activeStepId = 4;
    simStats.downloads++;
    addSimLog(
      'danger',
      'DOWNLOAD CANCELLED',
      isDev
        ? 'flaggedTabs.has(104) === true & filename="invoice_update.exe" -> chrome.downloads.cancel()'
        : 'Tab berbahaya mencoba mengunduh invoice_update.exe -> Unduhan dibatalkan otomatis.'
    );
    renderArchitectureView(AppState);
  });

  document.getElementById('sim-btn-notif')?.addEventListener('click', () => {
    activeStepId = 2;
    simStats.notifications++;
    addSimLog(
      'warn',
      'NOTIFICATION DENIED',
      isDev
        ? 'Notification.requestPermission() intercepted in MAIN world -> Promise.resolve("denied") + NOTIFICATION_BLOCKED'
        : 'Situs mencoba memunculkan pop-up notifikasi spam -> Ditolak diam-diam di pintu depan.'
    );
    renderArchitectureView(AppState);
  });

  document.getElementById('sim-btn-dom')?.addEventListener('click', () => {
    activeStepId = 3;
    simStats.domBlocks++;
    addSimLog(
      'danger',
      'DOM LOGIN INJECTION',
      isDev
        ? '<form action="https://harvest.top"><input type="password"> detected -> FAKE_LOGIN_ML (+35 risk) -> Shadow DOM Overlay'
        : 'Formulir login palsu yang mengirim password ke domain asing terdeteksi -> Layar peringatan aktif.'
    );
    renderArchitectureView(AppState);
  });

  // Bind optional code inspector trigger
  mount.querySelectorAll('[data-inspect]').forEach((btn) => {
    btn.addEventListener('click', () => {
      window.dispatchEvent(new CustomEvent('phishguard:inspect', { detail: { key: btn.getAttribute('data-inspect') } }));
    });
  });
}
