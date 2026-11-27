/**
 * PhishGuard Visualizer — Phase 7: On-Demand Slide-Over Code Inspector Drawer
 */

import { AppState } from '../app.js';
import { CODE_SNIPPETS } from '../engine/code_snippets.js';

function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function openCodeDrawer(snippetKey) {
  const entry = CODE_SNIPPETS[snippetKey];
  if (!entry) return;

  const backdrop = document.getElementById('drawer-backdrop');
  const drawer = document.getElementById('code-drawer');
  const titleEl = document.getElementById('drawer-title');
  const pathEl = document.getElementById('drawer-path');
  const bodyEl = drawer?.querySelector('.drawer-body');

  if (!drawer || !bodyEl) return;

  const isID = AppState.lang === 'id';
  titleEl.textContent = isID ? entry.titleID : entry.titleEN;
  pathEl.textContent = entry.files.map((f) => f.path).join(' · ');

  bodyEl.innerHTML = entry.files
    .map(
      (file) => `
      <div style="margin-bottom:20px;">
        <div class="mono" style="font-size:11px; color:var(--text-muted); margin-bottom:8px;">${escapeHtml(file.path)}</div>
        <pre class="code-pre">${escapeHtml(file.code)}</pre>
      </div>
    `
    )
    .join('');

  backdrop?.classList.add('is-open');
  drawer.classList.add('is-open');
  drawer.setAttribute('aria-hidden', 'false');
}

export function initCodeDrawer() {
  window.addEventListener('phishguard:inspect', (e) => {
    const key = e.detail?.key;
    if (key) openCodeDrawer(key);
  });

  window.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      document.getElementById('drawer-backdrop')?.classList.remove('is-open');
      document.getElementById('code-drawer')?.classList.remove('is-open');
    }
  });
}
