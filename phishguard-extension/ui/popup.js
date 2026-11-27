/**
 * PhishGuard Popup Controller (Phase 5)
 * Connects ui/popup.html to background/service_worker.js and chrome.storage.local.
 * Implements Section 6 (GET_CURRENT_TAB_STATUS, ADD_USER_WHITELIST, SET_FEATURE_TOGGLE)
 * and Section 7.2 UI & UX specifications.
 */

'use strict';

const FEATURE_KEYS = [
  'typosquatting',
  'blacklistCloud',
  'fakeLoginML',
  'downloadRedirect',
  'notificationSpam'
];

const MULTI_PART_CCTLDS = new Set([
  'co.id', 'ac.id', 'go.id', 'or.id', 'web.id',
  'sch.id', 'mil.id', 'net.id', 'co.uk', 'org.uk', 'com.au', 'co.jp'
]);

function extractRegistrableDomain(hostname) {
  if (!hostname) return '';
  const lower = hostname.toLowerCase().replace(/\.$/, '').split(':')[0];
  const parts = lower.split('.');
  if (parts.length <= 1) return lower;
  if (parts.length >= 3) {
    const lastTwo = parts.slice(-2).join('.');
    if (MULTI_PART_CCTLDS.has(lastTwo)) return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function parseTabHost(url) {
  if (!url) return { hostname: '', registrableDomain: '', isWebUrl: false };
  try {
    const parsed = new URL(url);
    const isWebUrl = parsed.protocol === 'http:' || parsed.protocol === 'https:';
    const hostname = parsed.hostname.toLowerCase();
    return {
      hostname,
      registrableDomain: extractRegistrableDomain(hostname),
      isWebUrl
    };
  } catch (_) {
    return { hostname: '', registrableDomain: '', isWebUrl: false };
  }
}

document.addEventListener('DOMContentLoaded', () => {
  const el = {
    masterToggle: document.getElementById('masterToggle'),
    currentDomain: document.getElementById('currentDomain'),
    statusBadge: document.getElementById('statusBadge'),
    riskScoreValue: document.getElementById('riskScoreValue'),
    mlProbValue: document.getElementById('mlProbValue'),
    reasonsList: document.getElementById('reasonsList'),
    whitelistBtn: document.getElementById('whitelistBtn'),
    statBlockedPages: document.getElementById('statBlockedPages'),
    statBlockedDownloads: document.getElementById('statBlockedDownloads'),
    statBlockedNotifications: document.getElementById('statBlockedNotifications'),
    featureToggles: Array.from(document.querySelectorAll('.feature-toggle'))
  };

  let activeDomainInfo = { hostname: '', registrableDomain: '', isWebUrl: false };
  let userWhitelistSet = new Set();

  function renderStats(stats) {
    const safeStats = stats || {};
    el.statBlockedPages.textContent = String(safeStats.blockedPages || 0);
    el.statBlockedDownloads.textContent = String(safeStats.blockedDownloads || 0);
    el.statBlockedNotifications.textContent = String(safeStats.blockedNotifications || 0);
  }

  function renderFeatureToggles(featuresEnabled) {
    const cfg = featuresEnabled || {};
    let anyEnabled = false;

    el.featureToggles.forEach((input) => {
      const key = input.dataset.feature;
      const isOn = cfg[key] !== false;
      input.checked = isOn;
      if (isOn) anyEnabled = true;
    });

    el.masterToggle.checked = anyEnabled;
  }

  function renderWhitelistButton(isTrusted, isWebUrl) {
    if (!isWebUrl || !activeDomainInfo.registrableDomain) {
      el.whitelistBtn.textContent = 'Whitelist Unavailable';
      el.whitelistBtn.classList.remove('is-whitelisted');
      el.whitelistBtn.disabled = true;
      return;
    }

    if (isTrusted) {
      el.whitelistBtn.textContent = 'Whitelisted \u2713';
      el.whitelistBtn.classList.add('is-whitelisted');
      el.whitelistBtn.disabled = true;
    } else {
      el.whitelistBtn.textContent = 'Whitelist This Domain';
      el.whitelistBtn.classList.remove('is-whitelisted');
      el.whitelistBtn.disabled = false;
    }
  }

  function renderReasons(reasons, fallbackText) {
    el.reasonsList.innerHTML = '';
    if (Array.isArray(reasons) && reasons.length > 0) {
      reasons.forEach((reason) => {
        const li = document.createElement('li');
        li.textContent = reason;
        el.reasonsList.appendChild(li);
      });
    } else {
      const li = document.createElement('li');
      li.className = 'reason-muted';
      li.textContent = fallbackText;
      el.reasonsList.appendChild(li);
    }
  }

  function renderCurrentPage(tabUrl, telemetry, isFlagged) {
    activeDomainInfo = parseTabHost(tabUrl);
    const domainLabel = (telemetry && telemetry.registrableDomain) ||
      activeDomainInfo.registrableDomain ||
      (activeDomainInfo.isWebUrl ? activeDomainInfo.hostname : 'Browser Internal Page');

    el.currentDomain.textContent = domainLabel;

    const isUserTrusted = Boolean(
      activeDomainInfo.registrableDomain &&
      (userWhitelistSet.has(activeDomainInfo.registrableDomain) ||
       userWhitelistSet.has(activeDomainInfo.hostname))
    );

    if (!activeDomainInfo.isWebUrl) {
      el.statusBadge.textContent = 'SAFE';
      el.statusBadge.className = 'badge badge-safe';
      el.riskScoreValue.textContent = '0 / 100';
      el.mlProbValue.textContent = 'N/A';
      el.mlProbValue.className = 'metric-value';
      renderReasons([], 'Browser internal or restricted page (not scanned).');
      renderWhitelistButton(false, false);
      return;
    }

    const riskScore = telemetry && typeof telemetry.riskScore === 'number' ? telemetry.riskScore : 0;
    const mlProb = telemetry && typeof telemetry.mlProbability === 'number' ? telemetry.mlProbability : 0;

    let status = (telemetry && telemetry.status) || 'SAFE';
    if (isUserTrusted && status !== 'SAFE_WHITELISTED') {
      status = 'SAFE_WHITELISTED';
    } else if (isFlagged || riskScore >= 60) {
      status = 'THREAT_BLOCKED';
    } else if (riskScore >= 30 && status === 'SAFE') {
      status = 'SUSPICIOUS';
    }

    el.riskScoreValue.textContent = `${riskScore} / 100`;

    if (status === 'SAFE_WHITELISTED') {
      el.statusBadge.textContent = 'SAFE (WHITELISTED)';
      el.statusBadge.className = 'badge badge-whitelisted';
      el.mlProbValue.textContent = 'Bypassed (Whitelisted)';
      el.mlProbValue.className = 'metric-value bypassed';
      renderReasons(
        telemetry && telemetry.reasons,
        'Domain terverifikasi di Whitelist.'
      );
      renderWhitelistButton(true, true);
    } else if (status === 'THREAT_BLOCKED') {
      el.statusBadge.textContent = 'THREAT BLOCKED';
      el.statusBadge.className = 'badge badge-threat';
      el.mlProbValue.textContent = `${(mlProb * 100).toFixed(1)}%`;
      el.mlProbValue.className = 'metric-value';
      renderReasons(
        telemetry && telemetry.reasons,
        'High-risk phishing indicators detected on this page.'
      );
      renderWhitelistButton(false, true);
    } else if (status === 'SUSPICIOUS') {
      el.statusBadge.textContent = 'SUSPICIOUS';
      el.statusBadge.className = 'badge badge-suspicious';
      el.mlProbValue.textContent = `${(mlProb * 100).toFixed(1)}%`;
      el.mlProbValue.className = 'metric-value';
      renderReasons(
        telemetry && telemetry.reasons,
        'Moderate suspicious indicators detected.'
      );
      renderWhitelistButton(false, true);
    } else {
      el.statusBadge.textContent = 'SAFE';
      el.statusBadge.className = 'badge badge-safe';
      el.mlProbValue.textContent = `${(mlProb * 100).toFixed(1)}%`;
      el.mlProbValue.className = 'metric-value';
      renderReasons(
        telemetry && telemetry.reasons,
        'No active phishing indicators detected.'
      );
      renderWhitelistButton(false, true);
    }
  }

  async function loadDashboardState() {
    try {
      const [localData, swResponse] = await Promise.all([
        chrome.storage.local.get(['stats', 'featuresEnabled', 'userWhitelist']).catch(() => ({})),
        chrome.runtime.sendMessage({ type: 'GET_CURRENT_TAB_STATUS' }).catch(() => null)
      ]);

      if (Array.isArray(localData.userWhitelist)) {
        userWhitelistSet = new Set(localData.userWhitelist.map(d => d.toLowerCase()));
      }

      const stats = (swResponse && swResponse.stats) || localData.stats || {};
      const featuresEnabled = (swResponse && swResponse.featuresEnabled) || localData.featuresEnabled || {};

      renderStats(stats);
      renderFeatureToggles(featuresEnabled);
      renderCurrentPage(
        swResponse && swResponse.url,
        swResponse && swResponse.telemetry,
        Boolean(swResponse && swResponse.isFlagged)
      );
    } catch (err) {
      console.error('[PhishGuard Popup] Load error:', err);
    }
  }

  // Whitelist This Domain button
  el.whitelistBtn.addEventListener('click', async () => {
    if (!activeDomainInfo.isWebUrl || !activeDomainInfo.registrableDomain) return;

    try {
      await chrome.runtime.sendMessage({
        type: 'ADD_USER_WHITELIST',
        payload: {
          hostname: activeDomainInfo.hostname,
          registrableDomain: activeDomainInfo.registrableDomain
        }
      });

      userWhitelistSet.add(activeDomainInfo.registrableDomain.toLowerCase());
      renderCurrentPage(
        `https://${activeDomainInfo.hostname}`,
        {
          registrableDomain: activeDomainInfo.registrableDomain,
          status: 'SAFE_WHITELISTED',
          riskScore: 0,
          mlProbability: 0,
          reasons: ['Domain ditambahkan ke User Whitelist']
        },
        false
      );
    } catch (err) {
      console.error('[PhishGuard Popup] Whitelist error:', err);
    }
  });

  // Individual feature switches
  el.featureToggles.forEach((input) => {
    input.addEventListener('change', async () => {
      const feature = input.dataset.feature;
      const enabled = input.checked;

      // Sync master switch state
      el.masterToggle.checked = el.featureToggles.some(t => t.checked);

      try {
        await chrome.runtime.sendMessage({
          type: 'SET_FEATURE_TOGGLE',
          payload: { feature, enabled }
        });
      } catch (err) {
        console.error('[PhishGuard Popup] Toggle error:', err);
      }
    });
  });

  // Global Master Switch
  el.masterToggle.addEventListener('change', async () => {
    const enabled = el.masterToggle.checked;
    el.featureToggles.forEach((input) => {
      input.checked = enabled;
    });

    try {
      await Promise.all(
        FEATURE_KEYS.map((feature) =>
          chrome.runtime.sendMessage({
            type: 'SET_FEATURE_TOGGLE',
            payload: { feature, enabled }
          })
        )
      );
    } catch (err) {
      console.error('[PhishGuard Popup] Master toggle error:', err);
    }
  });

  // Live updates if chrome.storage.local changes while popup is open
  if (chrome.storage && chrome.storage.onChanged) {
    chrome.storage.onChanged.addListener((changes, areaName) => {
      if (areaName !== 'local') return;
      if (changes.stats && changes.stats.newValue) {
        renderStats(changes.stats.newValue);
      }
      if (changes.featuresEnabled && changes.featuresEnabled.newValue) {
        renderFeatureToggles(changes.featuresEnabled.newValue);
      }
    });
  }

  loadDashboardState();
});
