/**
 * PhishGuard Isolated World Content Script
 * Bridge for Notification Spam Blocker (Section 4.6 & Section 6):
 *  - Forwards NOTIFICATION_BLOCKED from content_main.js (MAIN world) to service_worker.js
 *  - Syncs whitelist & notificationSpam feature toggle back to content_main.js
 */

(function () {
  'use strict';

  // Forward blocked notification events from MAIN world to Service Worker
  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data) return;
    if (event.data.source === 'PHISHGUARD_MAIN' && event.data.type === 'NOTIFICATION_BLOCKED') {
      try {
        chrome.runtime.sendMessage({
          type: 'NOTIFICATION_BLOCKED',
          payload: event.data.payload || {}
        }).catch(() => {});
      } catch (_) {}
    }
  });

  // Sync whitelist status and notificationSpam toggle to MAIN world
  async function syncNotificationConfigToMain() {
    try {
      const hostname = (window.location && window.location.hostname) ? window.location.hostname.toLowerCase() : '';
      const reg = (typeof PhishGuardUtils !== 'undefined' && PhishGuardUtils.getRegistrableDomain)
        ? PhishGuardUtils.getRegistrableDomain(hostname)
        : hostname;

      const [whitelistRes, localData, sessionData] = await Promise.all([
        fetch(chrome.runtime.getURL('data/whitelist_domains.json')).then(r => r.json()).catch(() => []),
        chrome.storage.local.get(['featuresEnabled', 'userWhitelist']).catch(() => ({})),
        chrome.storage.session.get(['sessionAllowedHostnames']).catch(() => ({}))
      ]);

      const whitelistSet = new Set((whitelistRes || []).map(d => d.toLowerCase()));
      const userSet = new Set((localData.userWhitelist || []).map(d => d.toLowerCase()));
      const sessionSet = new Set((sessionData.sessionAllowedHostnames || []).map(d => d.toLowerCase()));

      const isWhitelisted =
        whitelistSet.has(hostname) || whitelistSet.has(reg) ||
        userSet.has(hostname) || userSet.has(reg) ||
        sessionSet.has(hostname) || sessionSet.has(reg);

      const notificationSpamEnabled =
        !localData.featuresEnabled || localData.featuresEnabled.notificationSpam !== false;

      window.postMessage({
        source: 'PHISHGUARD_ISOLATED',
        type: 'SYNC_NOTIFICATION_CONFIG',
        payload: {
          isWhitelisted,
          notificationSpamEnabled
        }
      }, '*');
    } catch (_) {}
  }

  syncNotificationConfigToMain();
})();
