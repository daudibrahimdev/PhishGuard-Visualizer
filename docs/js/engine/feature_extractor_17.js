/**
 * PhishGuard Visualizer — Exact 17-Feature PhiUSIIL Extractor
 * Strictly matches Section 5 of ai_blueprint_phishguard_extension.md
 * and the 17-input contract of core/ml_model.js (score(input)).
 */

const SENSITIVE_KEYWORDS = [
  'login',
  'verify',
  'update',
  'secure',
  'account',
  'banking',
  'signin'
];

const RISKY_TLD_OR_HOSTING = [
  '.xyz',
  '.top',
  '.click',
  '.tk',
  '.ml',
  '.ga',
  '.cf',
  '.pages.dev',
  '.vercel.app',
  '.workers.dev'
];

export function calculateShannonEntropy(str) {
  if (!str || str.length === 0) return 0.0;
  const len = str.length;
  const freq = Object.create(null);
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

function countChar(str, ch) {
  let count = 0;
  for (let i = 0; i < str.length; i++) {
    if (str[i] === ch) count++;
  }
  return count;
}

export function extractFeatures17(rawUrl) {
  let urlStr = (rawUrl || '').trim();
  if (urlStr && !/^https?:\/\//i.test(urlStr)) {
    urlStr = 'https://' + urlStr;
  }

  let parsed;
  try {
    parsed = new URL(urlStr);
  } catch {
    parsed = new URL('http://invalid.local');
    urlStr = parsed.href;
  }

  const lowerUrl = urlStr.toLowerCase();
  const hostname = (parsed.host || parsed.hostname || '').toLowerCase();

  const f0 = lowerUrl.startsWith('https://') ? 1 : 0;
  const f1 = urlStr.length;
  const f2 = hostname.length;
  const f3 = countChar(urlStr, '.');
  const f4 = countChar(urlStr, '-');
  const f5 = countChar(urlStr, '@');
  const f6 = countChar(urlStr, '?');
  const f7 = countChar(urlStr, '=');
  const f8 = countChar(urlStr, '/');

  let digitCount = 0;
  for (let i = 0; i < urlStr.length; i++) {
    const code = urlStr.charCodeAt(i);
    if (code >= 48 && code <= 57) digitCount++;
  }
  const f9 = digitCount;
  const f10 = Number((digitCount / Math.max(urlStr.length, 1)).toFixed(6));
  const f11 = countChar(hostname, '.');
  const f12 = Number(calculateShannonEntropy(hostname).toFixed(6));
  const f13 = Number(calculateShannonEntropy(urlStr).toFixed(6));
  const f14 = /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname) ? 1 : 0;
  const f15 = SENSITIVE_KEYWORDS.some((kw) => lowerUrl.includes(kw)) ? 1 : 0;
  const f16 = RISKY_TLD_OR_HOSTING.some((suffix) => parsed.hostname.toLowerCase().endsWith(suffix)) ? 1 : 0;

  const features = [
    f0, f1, f2, f3, f4, f5, f6, f7, f8,
    f9, f10, f11, f12, f13, f14, f15, f16
  ];

  const metadata = [
    { index: 0, name: 'is_https', value: f0, formula: "startsWith('https://') ? 1 : 0", descriptionID: 'Apakah URL memakai protokol HTTPS terenkripsi.', descriptionEN: 'Whether URL uses encrypted HTTPS protocol.' },
    { index: 1, name: 'url_length', value: f1, formula: 'urlStr.length', descriptionID: 'Panjang total karakter URL.', descriptionEN: 'Total character length of the URL.' },
    { index: 2, name: 'hostname_length', value: f2, formula: 'hostname.length', descriptionID: 'Panjang nama host/domain.', descriptionEN: 'Character length of hostname/netloc.' },
    { index: 3, name: 'url_dot_count', value: f3, formula: "count('.', urlStr)", descriptionID: 'Jumlah tanda titik (.) di seluruh URL.', descriptionEN: 'Count of dot (.) characters in URL.' },
    { index: 4, name: 'hyphen_count', value: f4, formula: "count('-', urlStr)", descriptionID: 'Jumlah tanda hubung (-) yang sering dipakai combo-squatting.', descriptionEN: 'Count of hyphen (-) characters often used in combo-squatting.' },
    { index: 5, name: 'at_count', value: f5, formula: "count('@', urlStr)", descriptionID: 'Jumlah simbol @ (pengecoh kredensial URL).', descriptionEN: 'Count of @ symbols (URL credential obfuscation).' },
    { index: 6, name: 'question_count', value: f6, formula: "count('?', urlStr)", descriptionID: 'Jumlah karakter tanda tanya (?) parameter query.', descriptionEN: 'Count of question mark (?) query delimiters.' },
    { index: 7, name: 'equals_count', value: f7, formula: "count('=', urlStr)", descriptionID: 'Jumlah tanda sama dengan (=) pada parameter.', descriptionEN: 'Count of equals (=) signs in query parameters.' },
    { index: 8, name: 'slash_count', value: f8, formula: "count('/', urlStr)", descriptionID: 'Jumlah garis miring (/) kedalaman path.', descriptionEN: 'Count of forward slashes (/) indicating path depth.' },
    { index: 9, name: 'digit_count', value: f9, formula: 'count(0-9, urlStr)', descriptionID: 'Total angka numerik di URL.', descriptionEN: 'Total numeric digits in the URL.' },
    { index: 10, name: 'digit_ratio', value: f10, formula: 'digit_count / max(len, 1)', descriptionID: 'Rasio angka terhadap panjang URL.', descriptionEN: 'Ratio of digits to total URL length.' },
    { index: 11, name: 'hostname_dot_count', value: f11, formula: "count('.', hostname)", descriptionID: 'Jumlah titik pada hostname (indikasi subdomain bertingkat).', descriptionEN: 'Count of dots in hostname (subdomain depth indicator).' },
    { index: 12, name: 'hostname_entropy', value: f12, formula: 'H(hostname)', descriptionID: 'Shannon Entropy pada hostname (keacakan DGA).', descriptionEN: 'Shannon Entropy over hostname characters.' },
    { index: 13, name: 'url_entropy', value: f13, formula: 'H(urlStr)', descriptionID: 'Shannon Entropy pada keseluruhan string URL.', descriptionEN: 'Shannon Entropy over the entire URL string.' },
    { index: 14, name: 'is_ip_address', value: f14, formula: 'IPv4 regex match', descriptionID: 'Apakah host berupa alamat IP mentah tanpa domain.', descriptionEN: 'Whether host is a raw IPv4 address.' },
    { index: 15, name: 'has_sensitive_keyword', value: f15, formula: 'includes(login|verify|...)', descriptionID: 'Mengandung kata sensitif (login, verify, banking, dll).', descriptionEN: 'Contains sensitive phishing keywords (login, verify, etc).' },
    { index: 16, name: 'is_risky_tld_or_hosting', value: f16, formula: 'endsWith(.xyz|.pages.dev|...)', descriptionID: 'Memakai TLD berisiko (.xyz/.tk) atau cloud hosting gratisan.', descriptionEN: 'Uses risky TLD (.xyz/.tk) or abused free cloud hosting.' }
  ];

  return {
    url: urlStr,
    parsedUrl: parsed,
    features,
    metadata
  };
}
