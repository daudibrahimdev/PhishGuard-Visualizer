/**
 * PhishGuard Main World Content Script
 * PHASE 4 — Feature 5: Browser Notification Spam Blocker (Section 4.6)
 *
 * Runs in "world": "MAIN" at "run_at": "document_start" BEFORE any webpage script executes.
 * Overrides window.Notification.requestPermission and Notification.permission getter
 * on non-whitelisted origins, and notifies content_isolated.js via window.postMessage
 * so blockedNotifications is incremented in service_worker.js.
 */

(function () {
  'use strict';

  if (typeof window === 'undefined' || typeof window.Notification === 'undefined') {
    return;
  }

  // Multi-part ccTLDs for accurate eTLD+1 extraction at document_start
  const MULTI_PART_CCTLDS = new Set([
    'co.id', 'ac.id', 'go.id', 'or.id', 'web.id',
    'sch.id', 'mil.id', 'net.id', 'co.uk', 'org.uk', 'com.au', 'co.jp'
  ]);

  // Core trusted registrable domains (synchronized with data/whitelist_domains.json)
  // Allows immediate synchronous decision at document_start before document_idle runs.
  const TRUSTED_DOMAINS = new Set([
    'google.com', 'klikbca.com', 'bca.co.id', 'bankmandiri.co.id', 'bri.co.id',
    'bni.co.id', 'cimbniaga.co.id', 'btn.co.id', 'bankbsi.co.id', 'jenius.com',
    'tokopedia.com', 'shopee.co.id', 'bukalapak.com', 'blibli.com', 'lazada.co.id',
    'dana.id', 'ovo.id', 'gojek.com', 'grab.com', 'traveloka.com', 'tiket.com',
    'telkomsel.com', 'indosat.com', 'xl.co.id', 'kompas.com', 'detik.com',
    'pajak.go.id', 'kemkes.go.id', 'github.com', 'microsoft.com',
    'microsoftonline.com', 'live.com', 'office.com', 'apple.com', 'amazon.com',
    'paypal.com', 'facebook.com', 'instagram.com', 'whatsapp.com', 'youtube.com',
    'linkedin.com', 'x.com', 'twitter.com', 'netflix.com', 'spotify.com',
    'cloudflare.com', 'adobe.com', 'zoom.us', 'discord.com', 'wikipedia.org'
  ]);

  function getRegistrableDomain(hostname) {
    if (!hostname) return '';
    const lower = hostname.toLowerCase().replace(/\.$/, '').split(':')[0];
    const parts = lower.split('.');
    if (parts.length <= 1) return lower;
    if (parts.length >= 3) {
      const lastTwo = parts.slice(-2).join('.');
      if (MULTI_PART_CCTLDS.has(lastTwo)) {
        return parts.slice(-3).join('.');
      }
    }
    return parts.slice(-2).join('.');
  }

  function isInitialTrustedOrigin() {
    const host = (window.location && window.location.hostname) ? window.location.hostname.toLowerCase() : '';
    if (!host) return false;
    const reg = getRegistrableDomain(host);
    return TRUSTED_DOMAINS.has(host) || TRUSTED_DOMAINS.has(reg);
  }

  // Dynamic state synchronized from content_isolated.js (userWhitelist, sessionAllowed, feature toggle)
  let isWhitelistedOrigin = isInitialTrustedOrigin();
  let notificationSpamBlockerEnabled = true;

  window.addEventListener('message', (event) => {
    if (event.source !== window || !event.data) return;
    if (event.data.source === 'PHISHGUARD_ISOLATED' && event.data.type === 'SYNC_NOTIFICATION_CONFIG') {
      const cfg = event.data.payload || {};
      if (typeof cfg.isWhitelisted === 'boolean') {
        isWhitelistedOrigin = cfg.isWhitelisted;
      }
      if (typeof cfg.notificationSpamEnabled === 'boolean') {
        notificationSpamBlockerEnabled = cfg.notificationSpamEnabled;
      }
    }
  });

  function shouldBlockNotifications() {
    return notificationSpamBlockerEnabled && !isWhitelistedOrigin;
  }

  function reportBlockedNotification() {
    try {
      window.postMessage({
        source: 'PHISHGUARD_MAIN',
        type: 'NOTIFICATION_BLOCKED',
        payload: {
          hostname: window.location ? window.location.hostname : ''
        }
      }, '*');
    } catch (_) {}
  }

  // 1. Override Notification.requestPermission (Section 4.6.2)
  const originalRequestPermission =
    typeof window.Notification.requestPermission === 'function'
      ? window.Notification.requestPermission.bind(window.Notification)
      : null;

  try {
    Object.defineProperty(window.Notification, 'requestPermission', {
      configurable: true,
      writable: true,
      value: function (callback) {
        if (shouldBlockNotifications()) {
          reportBlockedNotification();
          if (typeof callback === 'function') {
            try { callback('denied'); } catch (_) {}
          }
          return Promise.resolve('denied');
        }
        if (originalRequestPermission) {
          return originalRequestPermission(callback);
        }
        return Promise.resolve('default');
      }
    });
  } catch (_) {
    // Fallback direct assignment if defineProperty fails
    window.Notification.requestPermission = function (callback) {
      if (shouldBlockNotifications()) {
        reportBlockedNotification();
        if (typeof callback === 'function') {
          try { callback('denied'); } catch (_) {}
        }
        return Promise.resolve('denied');
      }
      return originalRequestPermission
        ? originalRequestPermission(callback)
        : Promise.resolve('default');
    };
  }

  // 2. Wrap Notification.permission getter (Section 4.6.3)
  const originalPermDesc =
    Object.getOwnPropertyDescriptor(window.Notification, 'permission') ||
    Object.getOwnPropertyDescriptor(Object.getPrototypeOf(window.Notification), 'permission');

  try {
    Object.defineProperty(window.Notification, 'permission', {
      configurable: true,
      enumerable: true,
      get: function () {
        if (shouldBlockNotifications()) {
          return 'denied';
        }
        if (originalPermDesc && typeof originalPermDesc.get === 'function') {
          return originalPermDesc.get.call(window.Notification);
        }
        return 'default';
      }
    });
  } catch (_) {}
})();
