/**
 * PhishGuard Visualizer — 6-Stage Detection Pipeline Runner
 * Integrates extension data rules, PhishGuardUtils, 17-feature extraction,
 * real window.score(input) inference, and 50-tree path tracing.
 */

import { extractFeatures17, calculateShannonEntropy } from './feature_extractor_17.js';

export const PRESET_TEST_CASES = [
  {
    id: 'whitelisted_klikbca',
    labelID: 'Domain Resmi (Whitelist)',
    labelEN: 'Official Domain (Whitelist)',
    url: 'https://klikbca.com/login.htm',
    html: '<form action="/auth"><input type="password" name="pin"></form>'
  },
  {
    id: 'typosquat_xyz',
    labelID: 'Typosquatting + Risky TLD',
    labelEN: 'Typosquatting + Risky TLD',
    url: 'https://klikbc4-login.xyz/verify?session=982134',
    html: '<form action="https://harvest.top/collect"><input type="password"></form>'
  },
  {
    id: 'ip_http_signin',
    labelID: 'Alamat IP Mentah + HTTP',
    labelEN: 'Raw IP Address + HTTP',
    url: 'http://192.168.1.10/signin/account-update',
    html: '<form action="http://192.168.1.10/post"><input type="password"></form>'
  },
  {
    id: 'typo_tokopedia',
    labelID: 'Typosquatting (tokopedla)',
    labelEN: 'Typosquatting (tokopedla)',
    url: 'https://tokopedla.com/promo-cashback',
    html: ''
  },
  {
    id: 'short_domain_safe',
    labelID: 'Guardrail Domain Pendek (sana.id)',
    labelEN: 'Short-Domain Guardrail (sana.id)',
    url: 'https://sana.id/',
    html: ''
  },
  {
    id: 'abused_cloud',
    labelID: 'Abused Cloud Hosting (.pages.dev)',
    labelEN: 'Abused Cloud Hosting (.pages.dev)',
    url: 'https://bni-verify-portal-8821.pages.dev/update-account',
    html: '<form action="https://api.telegram.org/bot"><input type="password"></form>'
  }
];

let cachedRules = null;

export async function loadExtensionRules() {
  if (cachedRules) return cachedRules;

  try {
    const [wlRes, blRes, trRes] = await Promise.all([
      fetch('../phishguard-extension/data/whitelist_domains.json'),
      fetch('../phishguard-extension/data/blacklist_domains.json'),
      fetch('../phishguard-extension/data/threat_rules.json')
    ]);
    const whitelist = await wlRes.json();
    const blacklist = await blRes.json();
    const threatRules = await trRes.json();
    cachedRules = {
      whitelist,
      whitelistSet: new Set(whitelist.map((d) => d.toLowerCase())),
      blacklistSet: new Set(blacklist.map((d) => d.toLowerCase())),
      threatRules
    };
  } catch {
    const fallbackWl = ['google.com', 'klikbca.com', 'bca.co.id', 'tokopedia.com', 'dana.id', 'bni.co.id'];
    cachedRules = {
      whitelist: fallbackWl,
      whitelistSet: new Set(fallbackWl),
      blacklistSet: new Set(['klikbca-verify-login.xyz']),
      threatRules: {
        abused_hosting_suffixes: ['.pages.dev', '.vercel.app', '.workers.dev'],
        suspicious_tlds: ['.xyz', '.top', '.click', '.tk', '.ml', '.ga', '.cf', '.gq']
      }
    };
  }
  return cachedRules;
}

export function walkTree(rootNode, features) {
  const path = [];
  let curr = rootNode;
  let depth = 0;

  while (curr && !curr.v) {
    const val = features[curr.f];
    const goLeft = val <= curr.t;
    path.push({
      depth,
      featureIndex: curr.f,
      featureValue: val,
      threshold: curr.t,
      direction: goLeft ? 'left' : 'right',
      node: curr
    });
    curr = goLeft ? curr.l : curr.r;
    depth++;
  }

  return {
    path,
    leaf: curr ? curr.v : [0.5, 0.5]
  };
}

function inspectDomSnippet(html, currentRegistrable) {
  if (!html || !html.trim()) {
    return { hasPasswordInput: false, hasExternalFormAction: false, externalActionHost: null };
  }
  const hasPasswordInput = /<input[^>]*type\s*=\s*["']?password["']?/i.test(html);
  let hasExternalFormAction = false;
  let externalActionHost = null;

  const actionMatch = html.match(/<form[^>]*action\s*=\s*["']([^"']+)["']/i);
  if (actionMatch && actionMatch[1]) {
    const actionVal = actionMatch[1];
    if (/^https?:\/\//i.test(actionVal)) {
      try {
        const actionHost = new URL(actionVal).hostname.toLowerCase();
        const utils = window.PhishGuardUtils;
        const actionReg = utils ? utils.getRegistrableDomain(actionHost) : actionHost;
        if (actionReg && actionReg !== currentRegistrable) {
          hasExternalFormAction = true;
          externalActionHost = actionReg;
        }
      } catch {
        // ignore invalid URL
      }
    }
  }
  return { hasPasswordInput, hasExternalFormAction, externalActionHost };
}

export async function runPipeline(rawUrl, htmlSnippet = '', forestData = null) {
  const rules = await loadExtensionRules();
  const utils = window.PhishGuardUtils;
  const extracted = extractFeatures17(rawUrl);
  const hostname = extracted.parsedUrl.hostname.toLowerCase();
  const registrable = utils ? utils.getRegistrableDomain(hostname) : hostname;
  const norm = utils ? utils.normalizeDomain(registrable) : { normalized: registrable, isPunycode: false };

  let riskScore = 0;
  let threatType = 'NONE';
  const reasons = [];
  const stages = [];

  // STAGE 1: O(1) Whitelist & Blacklist Set Lookup
  const t1 = performance.now();
  const isWhitelisted = rules.whitelistSet.has(hostname) || rules.whitelistSet.has(registrable);
  const isBlacklisted = rules.blacklistSet.has(hostname) || rules.blacklistSet.has(registrable);

  if (isWhitelisted) {
    reasons.push('Domain terverifikasi di Whitelist (Guardrail 1 Bypass)');
    stages.push({
      id: 1,
      nameKey: 'stage1',
      status: 'bypass',
      durationMs: Number((performance.now() - t1).toFixed(2)),
      summary: `Whitelist HIT: "${registrable}" -> Bypass Stages 2-5`
    });
    for (let s = 2; s <= 5; s++) {
      stages.push({ id: s, nameKey: `stage${s}`, status: 'skipped', durationMs: 0, summary: 'Bypassed (Guardrail 1)' });
    }
    stages.push({
      id: 6,
      nameKey: 'stage6',
      status: 'safe',
      durationMs: 0.05,
      summary: 'SAFE_WHITELISTED (Risk Score: 0/100)'
    });

    return {
      url: extracted.url,
      hostname,
      registrableDomain: registrable,
      status: 'SAFE_WHITELISTED',
      threatType: 'NONE',
      riskScore: 0,
      mlProbability: 0,
      reasons,
      extracted,
      treeTraces: [],
      stages
    };
  }

  if (isBlacklisted) {
    riskScore += 100;
    threatType = 'BLACKLIST';
    reasons.push(`Domain "${registrable}" terdaftar di Blacklist`);
  }

  stages.push({
    id: 1,
    nameKey: 'stage1',
    status: isBlacklisted ? 'danger' : 'pass',
    durationMs: Number((performance.now() - t1).toFixed(2)),
    summary: isBlacklisted ? `Blacklist HIT: "${registrable}" (+100)` : `Not in Whitelist/Blacklist (${registrable})`
  });

  // STAGE 2: eTLD+1 & Typosquatting Similarity (>= 0.85)
  const t2 = performance.now();
  let bestTypo = null;
  if (utils) {
    for (const trusted of rules.whitelist) {
      const simRaw = utils.getLevenshteinSimilarity(registrable, trusted);
      const simNorm = utils.getLevenshteinSimilarity(norm.normalized, trusted);
      const sim = Math.max(simRaw, simNorm);
      if (sim >= 0.85 && sim < 1.0) {
        if (!bestTypo || sim > bestTypo.similarity) {
          bestTypo = { target: trusted, similarity: Number(sim.toFixed(4)) };
        }
      }
    }
  }
  if (bestTypo) {
    riskScore += 65;
    if (threatType === 'NONE') threatType = 'TYPOSQUATTING';
    reasons.push(`Typosquatting terdeteksi: mirip "${bestTypo.target}" (${(bestTypo.similarity * 100).toFixed(1)}%)`);
  }
  if (norm.isPunycode) {
    riskScore += 30;
    reasons.push('IDN Punycode (xn--) terdeteksi pada domain');
  }
  stages.push({
    id: 2,
    nameKey: 'stage2',
    status: bestTypo || norm.isPunycode ? 'danger' : 'pass',
    durationMs: Number((performance.now() - t2).toFixed(2)),
    summary: bestTypo
      ? `Typosquatting HIT: "${norm.normalized}" ~ "${bestTypo.target}" (${bestTypo.similarity})`
      : `eTLD+1: ${registrable} | Normalized: ${norm.normalized}`
  });

  // STAGE 3: Shannon Entropy & Risky TLD / Abused Hosting
  const t3 = performance.now();
  const hostEntropy = calculateShannonEntropy(hostname);
  const hasRiskyTld = (rules.threatRules.suspicious_tlds || []).some((t) => hostname.endsWith(t));
  const hasAbusedHosting = (rules.threatRules.abused_hosting_suffixes || []).some((h) => hostname.endsWith(h));

  if (hasRiskyTld) {
    riskScore += 20;
    reasons.push('Menggunakan TLD berisiko tinggi');
  }
  if (hasAbusedHosting) {
    riskScore += 20;
    reasons.push('Menggunakan layanan cloud hosting gratis yang sering disalahgunakan');
  }
  if (hostEntropy > 3.9) {
    riskScore += 15;
    reasons.push(`Entropi hostname tinggi (${hostEntropy.toFixed(2)} bits)`);
  }
  stages.push({
    id: 3,
    nameKey: 'stage3',
    status: hasRiskyTld || hasAbusedHosting || hostEntropy > 3.9 ? 'warn' : 'pass',
    durationMs: Number((performance.now() - t3).toFixed(2)),
    summary: `Entropy: ${hostEntropy.toFixed(2)} | RiskyTLD: ${hasRiskyTld} | AbusedCloud: ${hasAbusedHosting}`
  });

  // STAGE 4: 17-Feature Extraction & Optional DOM Inspection
  const t4 = performance.now();
  const domFindings = inspectDomSnippet(htmlSnippet, registrable);
  if (domFindings.hasPasswordInput && domFindings.hasExternalFormAction) {
    riskScore += 35;
    if (threatType === 'NONE') threatType = 'FAKE_LOGIN_ML';
    reasons.push(`Form password mengirim data ke domain eksternal (${domFindings.externalActionHost})`);
  }
  stages.push({
    id: 4,
    nameKey: 'stage4',
    status: domFindings.hasExternalFormAction ? 'danger' : 'pass',
    durationMs: Number((performance.now() - t4).toFixed(2)),
    summary: `17 Features extracted | PasswordInput: ${domFindings.hasPasswordInput} | ExtForm: ${domFindings.hasExternalFormAction}`
  });

  // STAGE 5: Real Random Forest score(input) & 50-Tree Trace
  const t5 = performance.now();
  let mlProbability = 0;
  if (typeof window.score === 'function') {
    const res = window.score(extracted.features);
    mlProbability = Array.isArray(res) ? Number(res[1]) || 0 : Number(res) || 0;
  }

  let treeTraces = [];
  if (forestData && Array.isArray(forestData.trees)) {
    treeTraces = forestData.trees.map((tree) => ({
      id: tree.id,
      ...walkTree(tree.root, extracted.features)
    }));
  }

  if (mlProbability >= 0.7) {
    riskScore += 45;
    if (threatType === 'NONE') threatType = 'FAKE_LOGIN_ML';
    reasons.push(`ML Model High Phishing Confidence (${(mlProbability * 100).toFixed(1)}%)`);
  } else if (mlProbability >= 0.45) {
    riskScore += 20;
    reasons.push(`ML Model Moderate Suspicion (${(mlProbability * 100).toFixed(1)}%)`);
  }

  stages.push({
    id: 5,
    nameKey: 'stage5',
    status: mlProbability >= 0.7 ? 'danger' : mlProbability >= 0.45 ? 'warn' : 'pass',
    durationMs: Number((performance.now() - t5).toFixed(2)),
    summary: `score(features) = ${(mlProbability * 100).toFixed(2)}% phishing across 50 trees`
  });

  // STAGE 6: Composite Risk Score & Final Decision
  const t6 = performance.now();
  const finalScore = Math.min(100, riskScore);
  let status = 'SAFE';
  if (finalScore >= 60) {
    status = 'THREAT_BLOCKED';
    if (threatType === 'TYPOSQUATTING' && mlProbability >= 0.7) threatType = 'HYBRID_THREAT';
  } else if (finalScore >= 30) {
    status = 'SUSPICIOUS';
  }

  if (reasons.length === 0) {
    reasons.push('Tidak ditemukan indikator phishing signifikan');
  }

  stages.push({
    id: 6,
    nameKey: 'stage6',
    status: status === 'THREAT_BLOCKED' ? 'danger' : status === 'SUSPICIOUS' ? 'warn' : 'safe',
    durationMs: Number((performance.now() - t6).toFixed(2)),
    summary: `${status} (Risk Score: ${finalScore}/100)`
  });

  return {
    url: extracted.url,
    hostname,
    registrableDomain: registrable,
    status,
    threatType,
    riskScore: finalScore,
    mlProbability,
    reasons,
    extracted,
    treeTraces,
    stages
  };
}
