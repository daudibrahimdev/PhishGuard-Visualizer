/**
 * PhishGuard Visualizer — Application State Store & Router
 */

import { I18N } from '../data/i18n.js';
import { renderArchitectureView } from './views/architecture_view.js';
import { renderPipelineView } from './views/pipeline_view.js';
import { renderMlForestView } from './views/ml_forest_view.js';
import { renderAlgoLabView } from './views/algo_lab_view.js';
import { initCodeDrawer } from './components/code_drawer.js';

export const AppState = {
  activeTab: 'architecture', // 'architecture' | 'pipeline' | 'ml_forest' | 'algo_lab'
  mode: 'presentation',      // 'presentation' | 'dev'
  lang: 'id',                // 'id' | 'en'
  forestData: null,
  currentUrl: 'https://klikbc4-login.xyz/verify',
  listeners: new Set(),

  subscribe(fn) {
    this.listeners.add(fn);
    return () => this.listeners.delete(fn);
  },

  setState(patch) {
    Object.assign(this, patch);
    this.listeners.forEach((fn) => fn(this));
  }
};

function renderTopbarAndShell(state) {
  const t = I18N[state.lang];

  document.getElementById('brand-title').textContent = t.brandTitle;
  document.getElementById('brand-sub').textContent = t.brandSub;

  // Update tab labels & active state
  document.querySelectorAll('[data-tab]').forEach((btn) => {
    const tabKey = btn.getAttribute('data-tab');
    btn.textContent = t.tabs[tabKey] || tabKey;
    btn.classList.toggle('is-active', state.activeTab === tabKey);
  });

  // Update mode buttons
  document.querySelectorAll('[data-mode]').forEach((btn) => {
    const modeKey = btn.getAttribute('data-mode');
    btn.textContent = t.modes[modeKey] || modeKey;
    btn.classList.toggle('is-active', state.mode === modeKey);
  });

  // Update language buttons
  document.querySelectorAll('[data-lang]').forEach((btn) => {
    const langKey = btn.getAttribute('data-lang');
    btn.classList.toggle('is-active', state.lang === langKey);
  });

  // Update active view panel & view header
  document.querySelectorAll('.view-panel').forEach((panel) => {
    const panelKey = panel.getAttribute('data-panel');
    panel.classList.toggle('is-active', state.activeTab === panelKey);
  });

  const viewCopy = t.views[state.activeTab];
  if (viewCopy) {
    const titleEl = document.getElementById(`title-${state.activeTab}`);
    const subEl = document.getElementById(`subtitle-${state.activeTab}`);
    if (titleEl) titleEl.textContent = viewCopy.title;
    if (subEl) {
      subEl.textContent = state.mode === 'dev' ? viewCopy.subtitleDev : viewCopy.subtitlePres;
    }
  }

  // Update footer status
  const footerStatus = document.getElementById('footer-ml-status');
  if (footerStatus) {
    const mlReady = typeof window.score === 'function' && state.forestData;
    footerStatus.textContent = mlReady
      ? `${t.common.treesLoaded} (${state.forestData.treeCount} trees)`
      : t.common.ready;
  }

  document.querySelectorAll('.phase-placeholder-note').forEach((el) => {
    el.textContent = t.common.phaseNote;
  });

  if (state.activeTab === 'architecture') {
    renderArchitectureView(state);
  } else if (state.activeTab === 'pipeline') {
    renderPipelineView(state);
  } else if (state.activeTab === 'ml_forest') {
    renderMlForestView(state);
  } else if (state.activeTab === 'algo_lab') {
    renderAlgoLabView(state);
  }
}

async function initApp() {
  // Bind navigation tabs
  document.querySelectorAll('[data-tab]').forEach((btn) => {
    btn.addEventListener('click', () => {
      AppState.setState({ activeTab: btn.getAttribute('data-tab') });
    });
  });

  // Bind mode toggles
  document.querySelectorAll('[data-mode]').forEach((btn) => {
    btn.addEventListener('click', () => {
      AppState.setState({ mode: btn.getAttribute('data-mode') });
    });
  });

  // Bind language toggles
  document.querySelectorAll('[data-lang]').forEach((btn) => {
    btn.addEventListener('click', () => {
      AppState.setState({ lang: btn.getAttribute('data-lang') });
    });
  });

  // Bind drawer close
  const backdrop = document.getElementById('drawer-backdrop');
  const closeBtn = document.getElementById('drawer-close');
  const closeDrawer = () => {
    backdrop?.classList.remove('is-open');
    document.getElementById('code-drawer')?.classList.remove('is-open');
  };
  backdrop?.addEventListener('click', closeDrawer);
  closeBtn?.addEventListener('click', closeDrawer);
  initCodeDrawer();

  AppState.subscribe(renderTopbarAndShell);

  // Load extracted 50-tree JSON
  try {
    const res = await fetch('./data/forest_trees.json');
    if (res.ok) {
      const forestData = await res.json();
      AppState.setState({ forestData });
    }
  } catch (err) {
    console.warn('Could not load forest_trees.json via fetch:', err);
  }

  renderTopbarAndShell(AppState);
}

document.addEventListener('DOMContentLoaded', initApp);
