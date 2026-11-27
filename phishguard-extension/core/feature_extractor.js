/**
 * PhishGuard Feature Extractor
 * Extracts exact 15-element numerical array from URL & DOM in the exact contract order (Section 5)
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    const utils = require('./utils.js');
    module.exports = factory(utils);
  } else {
    root.PhishGuardFeatureExtractor = factory(root.PhishGuardUtils);
  }
})(typeof self !== 'undefined' ? self : this, function (utils) {
  'use strict';

  const SUSPICIOUS_TLDS = new Set([
    '.xyz',
    '.top',
    '.click',
    '.tk',
    '.ml',
    '.ga',
    '.cf',
    '.gq',
    '.buzz',
    '.work'
  ]);

  const SENSITIVE_KEYWORDS = [
    'login',
    'verify',
    'secure',
    'update',
    'account',
    'banking',
    'signin',
    'confirm',
    'wallet',
    'promo'
  ];

  /**
   * Calculates Shannon Entropy H(X) = -SUM(p(xi) * log2(p(xi)))
   * @param {string} str
   * @returns {number}
   */
  function calculateEntropy(str) {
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
  }

  /**
   * Checks if string is IPv4 or IPv6
   * @param {string} hostname
   * @returns {number} 1 or 0
   */
  function isIpAddress(hostname) {
    if (!hostname) return 0;
    const clean = hostname.replace(/^\[|\]$/g, '');
    const ipv4Regex = /^(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
    if (ipv4Regex.test(clean)) return 1;

    // Standard IPv6 check
    if (clean.includes(':')) {
      const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$|^(([0-9a-fA-F]{1,4}:){1,7}|:):((:[0-9a-fA-F]{1,4}){1,7}|:)$/;
      if (ipv6Regex.test(clean)) return 1;
    }
    return 0;
  }

  /**
   * Calculates subdomain depth before eTLD+1
   * e.g., a.b.example.com -> 2
   * @param {string} hostname
   * @param {string} registrableDomain
   * @returns {number}
   */
  function calculateSubdomainDepth(hostname, registrableDomain) {
    if (!hostname || !registrableDomain) return 0;
    const host = hostname.toLowerCase();
    const reg = registrableDomain.toLowerCase();

    if (host === reg) return 0;
    if (!host.endsWith('.' + reg)) return 0;

    const subPrefix = host.slice(0, -(reg.length + 1));
    if (!subPrefix) return 0;
    return subPrefix.split('.').length;
  }

  /**
   * Computes minimum raw Levenshtein distance between eTLD+1 and whitelist
   * If whitelisted, returns 0.
   * @param {string} registrableDomain
   * @param {string[]} whitelist
   * @returns {number}
   */
  function calculateMinLevenshteinDist(registrableDomain, whitelist) {
    if (!registrableDomain || !Array.isArray(whitelist) || whitelist.length === 0) {
      return 0;
    }

    const reg = registrableDomain.toLowerCase();
    const levFunc = (utils && utils.levenshteinDistance) ? utils.levenshteinDistance : (a, b) => {
      if (a === b) return 0;
      return Math.abs(a.length - b.length) + 1;
    };

    let minDist = Infinity;
    for (let i = 0; i < whitelist.length; i++) {
      const whiteDomain = whitelist[i].toLowerCase();
      if (reg === whiteDomain) {
        return 0;
      }
      const dist = levFunc(reg, whiteDomain);
      if (dist < minDist) {
        minDist = dist;
      }
    }

    return minDist === Infinity ? 0 : minDist;
  }

  /**
   * Extracts 15 features in the exact contract order:
   * [0]  url_length               (int)
   * [1]  hostname_length          (int)
   * [2]  dot_count                (int)
   * [3]  hyphen_count             (int)
   * [4]  at_symbol_present        (0 | 1)
   * [5]  is_ip_address            (0 | 1)
   * [6]  is_https                 (0 | 1)
   * [7]  subdomain_depth          (int)
   * [8]  suspicious_tld           (0 | 1)
   * [9]  sensitive_keyword_count  (int)
   * [10] min_levenshtein_dist     (int)
   * [11] url_entropy              (float)
   * [12] has_password_input       (0 | 1)
   * [13] external_form_action     (0 | 1)
   * [14] external_resource_ratio   (float)
   *
   * @param {string|URL} inputUrl
   * @param {Document|null} doc
   * @param {string[]} [whitelist=[]]
   * @returns {number[]} array of 15 numbers
   */
  function extractFeatures(inputUrl, doc, whitelist = []) {
    let url;
    try {
      url = inputUrl instanceof URL ? inputUrl : new URL(inputUrl);
    } catch (e) {
      try {
        url = new URL('http://' + inputUrl);
      } catch (err) {
        url = {
          href: String(inputUrl || ''),
          hostname: String(inputUrl || ''),
          protocol: 'http:'
        };
      }
    }

    const href = url.href || '';
    const hostname = (url.hostname || '').toLowerCase();
    const hrefLower = href.toLowerCase();

    // Registrable domain using utils
    const registrableDomain = utils && utils.getRegistrableDomain
      ? utils.getRegistrableDomain(hostname)
      : hostname;

    // [0] url_length
    const f0 = href.length;

    // [1] hostname_length
    const f1 = hostname.length;

    // [2] dot_count
    const f2 = (hostname.match(/\./g) || []).length;

    // [3] hyphen_count
    const f3 = (hostname.match(/-/g) || []).length;

    // [4] at_symbol_present
    const f4 = href.includes('@') ? 1 : 0;

    // [5] is_ip_address
    const f5 = isIpAddress(hostname);

    // [6] is_https
    const f6 = url.protocol === 'https:' ? 1 : 0;

    // [7] subdomain_depth
    const f7 = calculateSubdomainDepth(hostname, registrableDomain);

    // [8] suspicious_tld
    let f8 = 0;
    for (const tld of SUSPICIOUS_TLDS) {
      if (hostname.endsWith(tld)) {
        f8 = 1;
        break;
      }
    }

    // [9] sensitive_keyword_count
    let f9 = 0;
    for (const kw of SENSITIVE_KEYWORDS) {
      let pos = 0;
      while ((pos = hrefLower.indexOf(kw, pos)) !== -1) {
        f9++;
        pos += kw.length;
      }
    }

    // [10] min_levenshtein_dist
    const f10 = calculateMinLevenshteinDist(registrableDomain, whitelist);

    // [11] url_entropy
    const f11 = parseFloat(calculateEntropy(href).toFixed(4));

    // [12] has_password_input
    let f12 = 0;
    if (doc && typeof doc.querySelector === 'function') {
      try {
        f12 = doc.querySelector('input[type="password"]') !== null ? 1 : 0;
      } catch (e) {
        f12 = 0;
      }
    }

    // [13] external_form_action
    let f13 = 0;
    if (doc && typeof doc.querySelectorAll === 'function') {
      try {
        const forms = doc.querySelectorAll('form');
        for (let i = 0; i < forms.length; i++) {
          const action = forms[i].getAttribute('action');
          if (action && !action.startsWith('#') && !action.startsWith('javascript:')) {
            try {
              const actionUrl = new URL(action, href);
              const actionReg = utils && utils.getRegistrableDomain
                ? utils.getRegistrableDomain(actionUrl.hostname)
                : actionUrl.hostname;
              if (actionReg && actionReg !== registrableDomain) {
                f13 = 1;
                break;
              }
            } catch (err) {
              // ignore invalid action URLs
            }
          }
        }
      } catch (e) {
        f13 = 0;
      }
    }

    // [14] external_resource_ratio
    let f14 = 0.0;
    if (doc && typeof doc.querySelectorAll === 'function') {
      try {
        const elements = doc.querySelectorAll('img[src], script[src], link[href]');
        let total = elements.length;
        let external = 0;

        for (let i = 0; i < elements.length; i++) {
          const el = elements[i];
          const rawSrc = el.getAttribute('src') || el.getAttribute('href') || '';
          if (!rawSrc || rawSrc.startsWith('data:') || rawSrc.startsWith('blob:') || rawSrc.startsWith('javascript:') || rawSrc.startsWith('#')) {
            continue;
          }
          try {
            const resUrl = new URL(rawSrc, href);
            const resReg = utils && utils.getRegistrableDomain
              ? utils.getRegistrableDomain(resUrl.hostname)
              : resUrl.hostname;
            if (resReg && resReg !== registrableDomain) {
              external++;
            }
          } catch (err) {
            // ignore
          }
        }

        const denom = Math.max(1, total);
        f14 = parseFloat((external / denom).toFixed(4));
      } catch (e) {
        f14 = 0.0;
      }
    }

    return [f0, f1, f2, f3, f4, f5, f6, f7, f8, f9, f10, f11, f12, f13, f14];
  }

  return {
    SUSPICIOUS_TLDS,
    SENSITIVE_KEYWORDS,
    calculateEntropy,
    isIpAddress,
    calculateSubdomainDepth,
    calculateMinLevenshteinDist,
    extractFeatures
  };
});
