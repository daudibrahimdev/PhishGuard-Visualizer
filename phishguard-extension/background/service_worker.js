/**
 * PhishGuard Background Service Worker
 * PHASE 3 — Feature 4: Cross-Feature State Correlation
 *
 * Implements:
 *  - flaggedTabs Map (persisted to chrome.storage.session)
 *  - Drive-by Download Prevention: Rule A (state-correlated) + Rule B (baseline guard)
 *  - Malicious Redirect Prevention via webNavigation.onCommitted
 *  - Full message handler for Section 6 contract:
 *      UPDATE_TAB_TELEMETRY, REPORT_THREAT, GET_CURRENT_TAB_STATUS,
 *      TEMP_ALLOW_DOMAIN, ADD_USER_WHITELIST, SET_FEATURE_TOGGLE, NOTIFICATION_BLOCKED
 */

'use strict';

// ─────────────────────────────────────────────────────────────────
// 1. STATE
// ─────────────────────────────────────────────────────────────────

/**
 * Active threat registry.
 * Key: tabId (number)
 * Value: { url, hostname, registrableDomain, status, threatType,
 *           reasons, riskScore, mlProbability, timestamp }
 */
const flaggedTabs = new Map();

/**
 * Live telemetry cache for every scanned tab (safe + threat).
 * Used by GET_CURRENT_TAB_STATUS so popup always shows latest state.
 * Key: tabId (number)
 * Value: same telemetry payload from UPDATE_TAB_TELEMETRY
 */
const tabTelemetry = new Map();

/**
 * Session-allowed hostnames ("Proceed Anyway" clicked).
 * Persisted to chrome.storage.session so it survives SW restarts.
 */
let sessionAllowedHostnames = new Set();

/**
 * User-whitelisted domains (saved permanently via popup button).
 * Persisted to chrome.storage.local.
 */
let userWhitelist = new Set();

/** Lifetime counters — persisted in chrome.storage.local */
let stats = { blockedPages: 0, blockedDownloads: 0, blockedNotifications: 0 };

/** Feature toggles — persisted in chrome.storage.local */
let featuresEnabled = {
  typosquatting: true,
  blacklistCloud: true,
  fakeLoginML: true,
  downloadRedirect: true,
  notificationSpam: true
};

/** Whitelist loaded from bundled JSON — O(1) Set */
const whitelistSet = new Set();

/** Blacklist loaded from bundled JSON — O(1) Set */
const blacklistSet = new Set();

/** High-risk executable extensions for Rule B */
const HIGH_RISK_EXTENSIONS = [
  '.exe', '.bat', '.cmd', '.scr', '.vbs', '.ps1', '.msi', '.apk', '.jar'
];

// ─────────────────────────────────────────────────────────────────
// 2. INITIALISATION
// ─────────────────────────────────────────────────────────────────

async function initialize() {
  try {
    // Load bundled whitelist into Set
    const wRes = await fetch(chrome.runtime.getURL('data/whitelist_domains.json'));
    const wData = await wRes.json();
    wData.forEach(d => whitelistSet.add(d.toLowerCase()));

    // Load bundled blacklist into Set
    const bRes = await fetch(chrome.runtime.getURL('data/blacklist_domains.json'));
    const bData = await bRes.json();
    bData.forEach(d => blacklistSet.add(d.toLowerCase()));

    // Restore persisted state from chrome.storage.local
    const local = await chrome.storage.local.get(['stats', 'featuresEnabled', 'userWhitelist']);
    if (local.stats) stats = { ...stats, ...local.stats };
    if (local.featuresEnabled) featuresEnabled = { ...featuresEnabled, ...local.featuresEnabled };
    if (Array.isArray(local.userWhitelist)) {
      local.userWhitelist.forEach(d => userWhitelist.add(d));
    }

    // Restore session state from chrome.storage.session
    const session = await chrome.storage.session.get(['sessionAllowedHostnames', 'flaggedTabsData']);
    if (Array.isArray(session.sessionAllowedHostnames)) {
      sessionAllowedHostnames = new Set(session.sessionAllowedHostnames);
    }
    if (session.flaggedTabsData && typeof session.flaggedTabsData === 'object') {
      for (const [tabId, entry] of Object.entries(session.flaggedTabsData)) {
        flaggedTabs.set(Number(tabId), entry);
      }
    }

    console.log('[PhishGuard SW] Initialized. Whitelist:', whitelistSet.size, 'domains.');
  } catch (err) {
    console.error('[PhishGuard SW] Initialization error:', err);
  }
}

// ─────────────────────────────────────────────────────────────────
// 3. HELPER UTILITIES (self-contained, no import of core/utils.js)
// ─────────────────────────────────────────────────────────────────

const MULTI_CCTLD = new Set([
  'co.id', 'ac.id', 'go.id', 'or.id', 'web.id',
  'sch.id', 'mil.id', 'net.id', 'co.uk', 'org.uk', 'com.au', 'co.jp'
]);

function getRegistrableDomain(hostname) {
  if (!hostname) return '';
  const lower = hostname.toLowerCase().replace(/\.$/, '').split(':')[0];
  const parts = lower.split('.');
  if (parts.length <= 1) return lower;
  if (parts.length >= 3) {
    const lastTwo = parts.slice(-2).join('.');
    if (MULTI_CCTLD.has(lastTwo)) return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function isKnownSafe(hostname) {
  if (!hostname) return false;
  const lower = hostname.toLowerCase();
  const reg = getRegistrableDomain(lower);
  return (
    whitelistSet.has(lower) ||
    whitelistSet.has(reg) ||
    userWhitelist.has(lower) ||
    userWhitelist.has(reg) ||
    sessionAllowedHostnames.has(lower) ||
    sessionAllowedHostnames.has(reg)
  );
}

// ─────────────────────────────────────────────────────────────────
// 4. PERSISTENCE HELPERS
// ─────────────────────────────────────────────────────────────────

function persistFlaggedTabs() {
  const obj = {};
  for (const [tabId, entry] of flaggedTabs.entries()) {
    obj[tabId] = entry;
  }
  chrome.storage.session.set({ flaggedTabsData: obj }).catch(() => {});
}

function persistStats() {
  chrome.storage.local.set({ stats }).catch(() => {});
}

function persistSessionAllowed() {
  chrome.storage.session.set({
    sessionAllowedHostnames: [...sessionAllowedHostnames]
  }).catch(() => {});
}

function persistUserWhitelist() {
  chrome.storage.local.set({ userWhitelist: [...userWhitelist] }).catch(() => {});
}

// ─────────────────────────────────────────────────────────────────
// 5. BADGE & NOTIFICATION HELPERS
// ─────────────────────────────────────────────────────────────────

function setBadge(tabId, isThreat) {
  const text = isThreat ? '!' : '';
  const color = isThreat ? '#ef4444' : '#22c55e';
  chrome.action.setBadgeText({ text, tabId }).catch(() => {});
  chrome.action.setBadgeBackgroundColor({ color, tabId }).catch(() => {});
}

function notifyUser(title, message) {
  if (typeof chrome !== 'undefined' && chrome.notifications && typeof chrome.notifications.create === 'function') {
    chrome.notifications.create(`pg-${Date.now()}`, {
      type: 'basic',
      iconUrl: 'ui/icon128.png',
      title,
      message,
      priority: 2
    }).catch(() => {
      console.warn('[PhishGuard SW] Notification failed:', title, message);
    });
  } else {
    console.log(`[PhishGuard SW] ${title}: ${message}`);
  }
}

// ─────────────────────────────────────────────────────────────────
// 6. FLAGGED TAB MANAGEMENT
// ─────────────────────────────────────────────────────────────────

function registerThreat(tabId, telemetry) {
  const entry = {
    url: telemetry.url,
    hostname: telemetry.hostname,
    registrableDomain: telemetry.registrableDomain,
    status: telemetry.status,
    threatType: telemetry.threatType,
    reasons: telemetry.reasons,
    riskScore: telemetry.riskScore,
    mlProbability: telemetry.mlProbability,
    timestamp: Date.now()
  };
  flaggedTabs.set(tabId, entry);
  tabTelemetry.set(tabId, entry);
  persistFlaggedTabs();
  setBadge(tabId, true);

  stats.blockedPages++;
  persistStats();

  console.log(`[PhishGuard SW] Threat registered — tab ${tabId}:`, entry.threatType, `(score: ${entry.riskScore})`);
}

function clearThreat(tabId) {
  if (flaggedTabs.has(tabId)) {
    flaggedTabs.delete(tabId);
    persistFlaggedTabs();
    setBadge(tabId, false);
    console.log(`[PhishGuard SW] Threat cleared — tab ${tabId}`);
  }
}

// ─────────────────────────────────────────────────────────────────
// 7. MESSAGE HANDLER (Section 6 — Full Contract)
// ─────────────────────────────────────────────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const { type, payload } = message || {};

  // ── 7.1 UPDATE_TAB_TELEMETRY ─────────────────────────────────
  if (type === 'UPDATE_TAB_TELEMETRY') {
    if (sender.tab && sender.tab.id != null) {
      tabTelemetry.set(sender.tab.id, { ...payload, timestamp: Date.now() });
      setBadge(sender.tab.id, payload.status === 'THREAT_BLOCKED' || payload.status === 'SUSPICIOUS');
    }
    sendResponse({ success: true });
    return false;
  }

  // ── 7.2 REPORT_THREAT ────────────────────────────────────────
  if (type === 'REPORT_THREAT') {
    if (sender.tab && sender.tab.id != null) {
      registerThreat(sender.tab.id, payload);
    }
    sendResponse({ success: true });
    return false;
  }

  // ── 7.3 GET_CURRENT_TAB_STATUS ───────────────────────────────
  if (type === 'GET_CURRENT_TAB_STATUS') {
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      const tab = tabs && tabs[0];
      if (!tab) {
        sendResponse({ tabId: null, telemetry: null, stats, featuresEnabled });
        return;
      }
      const tabId = tab.id;
      const telemetry = tabTelemetry.get(tabId) || null;
      const isFlagged = flaggedTabs.has(tabId);
      sendResponse({ tabId, url: tab.url, telemetry, isFlagged, stats, featuresEnabled });
    });
    return true; // keep message channel open for async query
  }

  // ── 7.4 TEMP_ALLOW_DOMAIN ────────────────────────────────────
  if (type === 'TEMP_ALLOW_DOMAIN') {
    const { hostname, registrableDomain } = payload || {};
    if (hostname) sessionAllowedHostnames.add(hostname.toLowerCase());
    if (registrableDomain) sessionAllowedHostnames.add(registrableDomain.toLowerCase());
    persistSessionAllowed();

    if (sender.tab && sender.tab.id != null) {
      clearThreat(sender.tab.id);
    }
    sendResponse({ success: true });
    return false;
  }

  // ── 7.5 ADD_USER_WHITELIST ───────────────────────────────────
  if (type === 'ADD_USER_WHITELIST') {
    const { hostname, registrableDomain } = payload || {};
    if (hostname) userWhitelist.add(hostname.toLowerCase());
    if (registrableDomain) userWhitelist.add(registrableDomain.toLowerCase());
    persistUserWhitelist();

    // Also clear current tab threat
    chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
      if (tabs && tabs[0]) clearThreat(tabs[0].id);
    });
    sendResponse({ success: true });
    return false;
  }

  // ── 7.6 SET_FEATURE_TOGGLE ───────────────────────────────────
  if (type === 'SET_FEATURE_TOGGLE') {
    const { feature, enabled } = payload || {};
    if (feature && typeof enabled === 'boolean') {
      featuresEnabled[feature] = enabled;
      chrome.storage.local.set({ featuresEnabled }).catch(() => {});
    }
    sendResponse({ success: true, featuresEnabled });
    return false;
  }

  // ── 7.7 NOTIFICATION_BLOCKED ─────────────────────────────────
  if (type === 'NOTIFICATION_BLOCKED') {
    stats.blockedNotifications++;
    persistStats();
    sendResponse({ success: true });
    return false;
  }

  // ── 7.8 GET_FEATURE_SETTINGS ─────────────────────────────────
  if (type === 'GET_FEATURE_SETTINGS') {
    sendResponse({ featuresEnabled });
    return false;
  }
});

// ─────────────────────────────────────────────────────────────────
// 8. DRIVE-BY DOWNLOAD PREVENTION (Section 4.5.2)
// ─────────────────────────────────────────────────────────────────

chrome.downloads.onCreated.addListener(async (downloadItem) => {
  if (!featuresEnabled.downloadRedirect) return;

  const { id: downloadId, tabId, url: downloadUrl, filename } = downloadItem;
  let blocked = false;
  let blockReason = '';

  // ── Rule A: State-Correlated Strict Block ───────────────────
  // If the download originates from a tab already flagged as phishing,
  // block it regardless of file type (catches archive smuggling: .zip, .rar, .iso, .pdf).
  if (tabId != null && tabId >= 0 && flaggedTabs.has(tabId)) {
    blocked = true;
    const threat = flaggedTabs.get(tabId);
    blockReason = `Download from phishing tab (${threat.hostname || 'unknown'}).`;
  }

  // ── Rule B: Baseline Unflagged Guard ────────────────────────
  if (!blocked) {
    // B1: HTML Smuggling via blob: or data: URL
    if (typeof downloadUrl === 'string' &&
        (downloadUrl.startsWith('blob:') || downloadUrl.startsWith('data:'))) {
      blocked = true;
      blockReason = 'HTML Smuggling blocked: download initiated via blob: or data: URL.';
    }
  }

  if (!blocked && filename) {
    // B2: High-risk executable from non-whitelisted origin
    const lowerName = filename.toLowerCase();
    const hasRiskyExt = HIGH_RISK_EXTENSIONS.some(ext => lowerName.endsWith(ext));

    if (hasRiskyExt) {
      let referringHostname = '';
      if (tabId != null && tabId >= 0) {
        try {
          const tab = await chrome.tabs.get(tabId);
          if (tab && tab.url) {
            referringHostname = new URL(tab.url).hostname;
          }
        } catch (_) {}
      }

      if (!isKnownSafe(referringHostname)) {
        blocked = true;
        blockReason = `High-risk executable "${lowerName}" from non-whitelisted origin` +
          (referringHostname ? ` (${referringHostname})` : '') + '.';
      }
    }
  }

  if (blocked) {
    try {
      await chrome.downloads.cancel(downloadId);
      stats.blockedDownloads++;
      persistStats();

      if (tabId != null && tabId >= 0) setBadge(tabId, true);

      notifyUser('PhishGuard: Download Blocked', blockReason);
      console.log(`[PhishGuard SW] Download ${downloadId} cancelled. Reason: ${blockReason}`);
    } catch (err) {
      console.error('[PhishGuard SW] Failed to cancel download:', err);
    }
  }
});

// ─────────────────────────────────────────────────────────────────
// 9. MALICIOUS REDIRECT & BLACKLIST PRE-NAVIGATION (Section 4.3 & 4.5.3)
// ─────────────────────────────────────────────────────────────────

chrome.webNavigation.onBeforeNavigate.addListener((details) => {
  if (details.frameId !== 0) return; // main frame only
  if (!featuresEnabled.blacklistCloud) return;

  let hostname = '';
  try {
    hostname = new URL(details.url).hostname.toLowerCase();
  } catch (_) {
    return;
  }
  if (!hostname || isKnownSafe(hostname)) return;

  const reg = getRegistrableDomain(hostname);
  if (blacklistSet.has(hostname) || blacklistSet.has(reg)) {
    registerThreat(details.tabId, {
      url: details.url,
      hostname,
      registrableDomain: reg,
      status: 'THREAT_BLOCKED',
      threatType: 'BLACKLIST',
      reasons: ['Domain matched local phishing blacklist (pre-navigation)'],
      riskScore: 100,
      mlProbability: 1.0
    });
  }
});

chrome.webNavigation.onCommitted.addListener((details) => {
  if (!featuresEnabled.downloadRedirect) return;
  if (details.frameId !== 0) return; // main frame only

  const { tabId, url, transitionType } = details;

  // Clear threat when user explicitly initiates navigation
  const isUserInitiated =
    transitionType === 'typed' ||
    transitionType === 'auto_bookmark' ||
    transitionType === 'start_page' ||
    transitionType === 'generated'; // address-bar auto-complete

  if (isUserInitiated) {
    clearThreat(tabId);
    return;
  }

  // Only act on tabs currently flagged as threats
  if (!flaggedTabs.has(tabId)) return;

  let targetHostname = '';
  try {
    targetHostname = new URL(url).hostname;
  } catch (_) {
    return;
  }

  // Allow if the destination is whitelisted / session-allowed
  if (isKnownSafe(targetHostname)) return;

  // Block cross-domain redirect from a flagged tab
  const threat = flaggedTabs.get(tabId);
  const prevReg = getRegistrableDomain(threat.hostname || '');
  const targetReg = getRegistrableDomain(targetHostname);

  if (targetReg && targetReg !== prevReg) {
    console.log(
      `[PhishGuard SW] Redirect blocked on tab ${tabId}:`,
      `${threat.hostname} → ${targetHostname} (${transitionType})`
    );
    chrome.tabs.update(tabId, { url: 'about:blank' }).catch(() => {});
    notifyUser(
      'PhishGuard: Redirect Blocked',
      `A malicious redirect from ${threat.hostname} to ${targetHostname} was stopped.`
    );
  }
});

// ─────────────────────────────────────────────────────────────────
// 10. TAB LIFECYCLE
// ─────────────────────────────────────────────────────────────────

// Remove threat state when a tab is closed
chrome.tabs.onRemoved.addListener((tabId) => {
  clearThreat(tabId);
  tabTelemetry.delete(tabId);
});

// ─────────────────────────────────────────────────────────────────
// 11. EXTENSION INSTALL / STARTUP
// ─────────────────────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(() => {
  console.log('[PhishGuard SW] Extension installed — initializing.');
  initialize();
});

chrome.runtime.onStartup.addListener(() => {
  console.log('[PhishGuard SW] Browser started — reinitializing PhishGuard SW.');
  initialize();
});

// Bootstrap immediately (handles mid-session SW activation)
initialize();
