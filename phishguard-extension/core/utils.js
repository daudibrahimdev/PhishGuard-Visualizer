/**
 * PhishGuard Core Utility Functions
 * eTLD+1 Parser, Homograph/Punycode Normalizer, and Levenshtein Similarity Ratio
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    root.PhishGuardUtils = factory();
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  // Multi-part ccTLDs explicitly specified in Section 4.1
  const MULTI_PART_CCTLDS = new Set([
    'co.id',
    'ac.id',
    'go.id',
    'or.id',
    'web.id',
    'sch.id',
    'mil.id',
    'net.id',
    'co.uk',
    'org.uk',
    'com.au',
    'co.jp'
  ]);

  /**
   * 1. Registrable Domain Extractor (eTLD+1)
   * Example: login.promo.klikbca.co.id -> klikbca.co.id
   *          sub.example.com -> example.com
   * @param {string} hostname
   * @returns {string} eTLD+1
   */
  function getRegistrableDomain(hostname) {
    if (!hostname || typeof hostname !== 'string') return '';

    // Strip trailing dot, port, or brackets if IPv6/raw host
    let cleanHost = hostname.toLowerCase().trim().replace(/\.$/, '');
    if (cleanHost.includes(':')) {
      cleanHost = cleanHost.split(':')[0];
    }

    const parts = cleanHost.split('.');
    if (parts.length <= 1) return cleanHost;

    // Check if IPv4 format
    const isIPv4 = /^(\d{1,3}\.){3}\d{1,3}$/.test(cleanHost);
    if (isIPv4) return cleanHost;

    // Check last 2 labels against multi-part ccTLDs
    if (parts.length >= 3) {
      const lastTwo = parts.slice(-2).join('.');
      if (MULTI_PART_CCTLDS.has(lastTwo)) {
        return parts.slice(-3).join('.');
      }
    }

    // Standard single-level TLD eTLD+1
    return parts.slice(-2).join('.');
  }

  /**
   * 2. Homograph & Punycode Normalizer
   * Detects xn-- prefixes and normalizes visual lookalike substitutions
   * @param {string} domain
   * @returns {{ normalized: string, isPunycode: boolean }}
   */
  function normalizeDomain(domain) {
    if (!domain || typeof domain !== 'string') {
      return { normalized: '', isPunycode: false };
    }

    const lower = domain.toLowerCase().trim();
    const isPunycode = lower.includes('xn--');

    // Visual lookalike substitutions from Section 4.1:
    // 0 -> o, 1 -> i, l -> i, vv -> w, rn -> m, @ -> a
    // Note: handle longer visual lookalikes first before single chars
    let normalized = lower
      .replace(/vv/g, 'w')
      .replace(/rn/g, 'm')
      .replace(/0/g, 'o')
      .replace(/1/g, 'i')
      .replace(/l/g, 'i')
      .replace(/@/g, 'a');

    return {
      normalized,
      isPunycode
    };
  }

  /**
   * Compute raw Levenshtein distance between two strings
   * @param {string} a
   * @param {string} b
   * @returns {number}
   */
  function levenshteinDistance(a, b) {
    if (a === b) return 0;
    if (!a.length) return b.length;
    if (!b.length) return a.length;

    const row = new Array(b.length + 1);
    for (let j = 0; j <= b.length; j++) {
      row[j] = j;
    }

    for (let i = 1; i <= a.length; i++) {
      let prevDiag = row[0];
      row[0] = i;
      const charA = a.charCodeAt(i - 1);

      for (let j = 1; j <= b.length; j++) {
        const temp = row[j];
        const cost = charA === b.charCodeAt(j - 1) ? 0 : 1;
        row[j] = Math.min(
          row[j] + 1,       // deletion
          row[j - 1] + 1,   // insertion
          prevDiag + cost   // substitution
        );
        prevDiag = temp;
      }
    }

    return row[b.length];
  }

  /**
   * 3. Normalized Levenshtein Similarity Ratio
   * Similarity = 1 - (LevenshteinDistance(str1, str2) / max(len(str1), len(str2)))
   * @param {string} str1
   * @param {string} str2
   * @returns {number} float between 0.0 and 1.0
   */
  function getLevenshteinSimilarity(str1, str2) {
    const s1 = typeof str1 === 'string' ? str1 : '';
    const s2 = typeof str2 === 'string' ? str2 : '';

    if (s1 === s2) return 1.0;
    const maxLen = Math.max(s1.length, s2.length);
    if (maxLen === 0) return 1.0;

    const dist = levenshteinDistance(s1, s2);
    const similarity = 1 - dist / maxLen;
    return Math.max(0.0, Math.min(1.0, similarity));
  }

  return {
    MULTI_PART_CCTLDS,
    getRegistrableDomain,
    normalizeDomain,
    levenshteinDistance,
    getLevenshteinSimilarity
  };
});
