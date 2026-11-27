/**
 * PhishGuard Visualizer — Verified Source Code Snippets Registry
 * Curated from ../phishguard-extension/ for On-Demand Code Inspection.
 */

export const CODE_SNIPPETS = {
  mv3_arch: {
    titleID: 'Arsitektur Runtime Chrome MV3',
    titleEN: 'Chrome MV3 Runtime Architecture',
    files: [
      {
        path: 'phishguard-extension/content/content_main.js (L94–L116)',
        code: `// 1. Override Notification.requestPermission (MAIN world, document_start)
const originalRequestPermission =
  typeof window.Notification.requestPermission === 'function'
    ? window.Notification.requestPermission.bind(window.Notification)
    : null;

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
    return originalRequestPermission
      ? originalRequestPermission(callback)
      : Promise.resolve('default');
  }
});`
      },
      {
        path: 'phishguard-extension/content/content_isolated.js (L12–L22)',
        code: `// Forward blocked notification events from MAIN world to Service Worker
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
});`
      }
    ]
  },

  pipeline_core: {
    titleID: 'Pipeline Deteksi & Ekstraksi Fitur',
    titleEN: 'Detection Pipeline & Feature Extraction',
    files: [
      {
        path: 'phishguard-visualizer/js/engine/feature_extractor_17.js (Contract 17 Fitur)',
        code: `// Exact 17-feature PhiUSIIL vector matching core/ml_model.js
const features = [
  f0,  // is_https
  f1,  // url_length
  f2,  // hostname_length
  f3,  // url_dot_count
  f4,  // hyphen_count
  f5,  // at_count
  f6,  // question_count
  f7,  // equals_count
  f8,  // slash_count
  f9,  // digit_count
  f10, // digit_ratio
  f11, // hostname_dot_count
  f12, // hostname_entropy
  f13, // url_entropy
  f14, // is_ip_address
  f15, // has_sensitive_keyword
  f16  // is_risky_tld_or_hosting
];`
      }
    ]
  },

  ml_model: {
    titleID: 'Random Forest Model (m2cgen 50 Trees)',
    titleEN: 'Random Forest Model (m2cgen 50 Trees)',
    files: [
      {
        path: 'phishguard-extension/core/ml_model.js (L1–L16 & L43435)',
        code: `// Auto-generated Random Forest Model (PhiUSIIL Official UCI ID 967 - 17 Features)
function score(input) {
    var var0;
    if (input[0] <= 0.5) {
        var0 = [0.0, 1.0];
    } else {
        if (input[13] <= 4.19017481803894) {
            if (input[8] <= 2.5) {
                if (input[1] <= 50.5) {
                    ...
                }
            }
        }
    }
    // ... var1 .. var49 ...
    return mulVectorNumber(
      addVectors(/* var0 + ... + var49 */),
      0.02
    );
}`
      }
    ]
  },

  utils_algo: {
    titleID: 'Utilitas Inti (eTLD+1, Homograph, Levenshtein)',
    titleEN: 'Core Utilities (eTLD+1, Homograph, Levenshtein)',
    files: [
      {
        path: 'phishguard-extension/core/utils.js (L38–L95)',
        code: `function getRegistrableDomain(hostname) {
  let cleanHost = hostname.toLowerCase().trim().replace(/\\.$/, '');
  if (cleanHost.includes(':')) cleanHost = cleanHost.split(':')[0];
  const parts = cleanHost.split('.');
  if (parts.length <= 1) return cleanHost;
  if (parts.length >= 3 && MULTI_PART_CCTLDS.has(parts.slice(-2).join('.'))) {
    return parts.slice(-3).join('.');
  }
  return parts.slice(-2).join('.');
}

function normalizeDomain(domain) {
  const lower = domain.toLowerCase().trim();
  const isPunycode = lower.includes('xn--');
  let normalized = lower
    .replace(/vv/g, 'w').replace(/rn/g, 'm')
    .replace(/0/g, 'o').replace(/1/g, 'i')
    .replace(/l/g, 'i').replace(/@/g, 'a');
  return { normalized, isPunycode };
}`
      },
      {
        path: 'phishguard-extension/core/utils.js (L139–L150)',
        code: `function getLevenshteinSimilarity(str1, str2) {
  if (str1 === str2) return 1.0;
  const maxLen = Math.max(str1.length, str2.length);
  if (maxLen === 0) return 1.0;
  const dist = levenshteinDistance(str1, str2);
  return Math.max(0.0, Math.min(1.0, 1 - dist / maxLen));
}`
      }
    ]
  },

  feature_17: {
    titleID: 'Kalkulasi Shannon Entropy',
    titleEN: 'Shannon Entropy Calculation',
    files: [
      {
        path: 'phishguard-extension/core/feature_extractor.js (L47–L64)',
        code: `function calculateEntropy(str) {
  if (!str || str.length === 0) return 0.0;
  const len = str.length;
  const freq = {};
  for (let i = 0; i < len; i++) {
    const ch = str[i];
    freq[ch] = (freq[ch] || 0) + 1;
  }
  let entropy = 0.0;
  for (const ch in freq) {
    const p = freq[ch] / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}`
      }
    ]
  }
};
