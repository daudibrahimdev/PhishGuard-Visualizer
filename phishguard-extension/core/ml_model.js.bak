/**
 * PhishGuard Embedded Machine Learning Model Interface
 * Pure JS Random Forest inference fallback interface conforming to Section 5.
 */

(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory();
  } else {
    const api = factory();
    root.score = api.score;
    root.predictPhishingProbability = api.predictPhishingProbability;
    root.PhishGuardML = api;
  }
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  /**
   * Predicts phishing probability [0.0 - 1.0] from 15 extracted features.
   * Replace the body of score(input) with m2cgen.export_to_javascript() output.
   *
   * @param {number[]} input - Array of 15 features matching contract:
   *  [0] url_length
   *  [1] hostname_length
   *  [2] dot_count
   *  [3] hyphen_count
   *  [4] at_symbol_present
   *  [5] is_ip_address
   *  [6] is_https
   *  [7] subdomain_depth
   *  [8] suspicious_tld
   *  [9] sensitive_keyword_count
   *  [10] min_levenshtein_dist
   *  [11] url_entropy
   *  [12] has_password_input
   *  [13] external_form_action
   *  [14] external_resource_ratio
   * @returns {number|number[]}
   */
  function score(input) {
    // Fallback weighted heuristic scoring before m2cgen replacement (exact logic from Section 5)
    let risk = 0.0;
    if (input[5] === 1) risk += 0.35; // IP address
    if (input[6] === 0 && input[12] === 1) risk += 0.40; // HTTP + Password
    if (input[8] === 1) risk += 0.20; // Suspicious TLD
    if (input[9] >= 2) risk += 0.25; // Multiple sensitive keywords
    if (input[10] > 0 && input[10] <= 2) risk += 0.50; // Close Levenshtein
    if (input[12] === 1 && input[13] === 1) risk += 0.45; // Password + External form
    return Math.min(1.0, risk);
  }

  function predictPhishingProbability(features) {
    const result = score(features);
    // Handle both scalar output and [prob_benign, prob_phishing] array from m2cgen
    return Array.isArray(result) ? result[1] : result;
  }

  return {
    score,
    predictPhishingProbability
  };
});
