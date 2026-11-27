# AI AGENT IMPLEMENTATION BLUEPRINT: PHISHGUARD EXTENSION

> **DIRECTIVE FOR AI CODING AGENT:**
> Treat this document as the single source of truth (Master Specification) for building the **PhishGuard** browser extension. Follow all architectural constraints, file structures, data schemas, and sequential execution phases strictly. Do not introduce external bundlers, frameworks, or remote API calls.
>
> **CRITICAL PROTECTION RULE FOR `core/ml_model.js`:**
> The file `core/ml_model.js` ALREADY EXISTS and contains a pre-trained Random Forest model (`function score(input)`) exported via `m2cgen` from the PhiUSIIL dataset (17 features). **DO NOT overwrite, regenerate, or alter the decision tree logic inside `score(input)` in `core/ml_model.js`.** Only wrap or invoke it safely.

---

## 1. SYSTEM CONSTRAINTS & ARCHITECTURE RULES

1. **Manifest Version:** Strictly **Chrome Extension Manifest V3** (`"manifest_version": 3`).
2. **Tech Stack:** Pure **Vanilla JavaScript (ES6+)**, HTML5, and CSS3. **ZERO** external runtime dependencies, **ZERO** bundlers (no Webpack, Vite, Rollup, or npm build steps required to load the extension).
3. **100% Client-Side Execution:** All URL parsing, heuristic checks, DOM inspection, download interception, notification blocking, and Machine Learning inference must run locally in the browser. Never send URLs or page content to any external server.
4. **CSP Compliance:** Do not use `eval()`, `new Function()`, or inline `<script>` tags inside HTML files.
5. **UI Isolation:** All warning banners/overlays injected into web pages must use **Shadow DOM** (`attachShadow({ mode: 'closed' })`) so host webpage CSS/JS cannot alter, hide, or bypass the warning screen.

---

## 2. DIRECTORY & FILE STRUCTURE

Create the exact folder and file hierarchy below:

```text
phishguard-extension/
├── manifest.json                   # Extension configuration, permissions, & script registration
├── background/
│   └── service_worker.js           # Central state manager, blacklist check, telemetry, & Feature 4 enforcement
├── content/
│   ├── content_isolated.js         # Isolated world: DOM observer, feature extraction, ML inference, & Shadow DOM overlay
│   └── content_main.js             # MAIN world: Overrides browser Notification APIs (Feature 5)
├── core/
│   ├── utils.js                    # eTLD+1 parser, Punycode/homograph normalizer, & Levenshtein ratio
│   ├── feature_extractor.js        # Extracts 17 numerical URL features (100% synced with PhiUSIIL Python script)
│   └── ml_model.js                 # Pre-generated Pure JS Random Forest model via m2cgen (DO NOT OVERWRITE score())
├── data/
│   ├── whitelist_domains.json      # Verified legitimate domains (Global + Indonesian targets)
│   ├── blacklist_domains.json      # Known malicious domains for O(1) Set lookup
│   └── threat_rules.json           # Abused cloud hosting suffixes, risky TLDs, & sensitive keywords
└── ui/
    ├── popup.html                  # Extension toolbar popup interface
    ├── popup.css                   # Clean dark/light security dashboard styling
    └── popup.js                    # Popup state rendering, risk breakdown, toggles, & manual whitelist
```

---

## 3. MANIFEST CONFIGURATION (`manifest.json`)

Configure `manifest.json` with the following exact permissions and script registrations:

- **Permissions:** `"storage"`, `"tabs"`, `"webNavigation"`, `"downloads"`, `"scripting"`
- **Host Permissions:** `"<all_urls>"`
- **Background:** `"service_worker": "background/service_worker.js"`, `"type": "module"`
- **Content Scripts:**
  1. **Main World Blocker (Feature 5):**
     - `"matches": ["<all_urls>"]`
     - `"js": ["content/content_main.js"]`
     - `"run_at": "document_start"`
     - `"world": "MAIN"`
  2. **Isolated World Analyzer (Features 1, 2, 3, ML Inference, & Overlay):**
     - `"matches": ["<all_urls>"]`
     - `"js": ["core/utils.js", "core/ml_model.js", "core/feature_extractor.js", "content/content_isolated.js"]`
     - `"run_at": "document_idle"`
     - `"world": "ISOLATED"`
- **Web Accessible Resources:** Expose `data/*.json` to `"<all_urls>"` so `content_isolated.js` can load local JSON rulesets via `chrome.runtime.getURL()`.

---

## 4. DETAILED TECHNICAL SPECIFICATIONS (5 CORE FEATURES + 2026 MITIGATIONS)

### 4.1 Core Utility Functions (`core/utils.js`)

1. **Registrable Domain Extractor (`getRegistrableDomain(hostname)`):**
   - Must accurately extract `eTLD+1` rather than naive `.slice(-2)` splitting.
   - Explicitly handle multi-part ccTLDs including: `.co.id`, `.ac.id`, `.go.id`, `.or.id`, `.web.id`, `.sch.id`, `.mil.id`, `.net.id`, `.co.uk`, `.org.uk`, `.com.au`, `.co.jp`.
   - *Example:* `login.promo.klikbca.co.id` $\rightarrow$ `klikbca.co.id`.
2. **Homograph & Punycode Normalizer (`normalizeDomain(domain)`):**
   - Detect `xn--` Punycode prefixes (flag `isPunycode = true`).
   - Normalize visual lookalike substitutions: `0` $\rightarrow$ `o`, `1` $\rightarrow$ `i`, `l` $\rightarrow$ `i`, `vv` $\rightarrow$ `w`, `rn` $\rightarrow$ `m`, `@` $\rightarrow$ `a`.
3. **Normalized Levenshtein Similarity (`getLevenshteinSimilarity(str1, str2)`):**
   - Formula:
     $$\text{Similarity} = 1 - \frac{\text{LevenshteinDistance}(str1, str2)}{\max(\text{len}(str1), \text{len}(str2))}$$
   - Returns a float between `0.0` and `1.0`.

---

### 4.2 Feature 1: Typosquatting & Combo-Squatting Detection

Executed in `content_isolated.js` using `core/utils.js` against `data/whitelist_domains.json` + user custom whitelist (`chrome.storage.local`):

1. **Guardrail 1 — Whitelist Bypass:**
   - Extract `currentRegistrable = getRegistrableDomain(location.hostname)`.
   - Check if `currentRegistrable` exists in `whitelist_domains.json`, user custom whitelist (`chrome.storage.local`), or session temporary allowlist (`chrome.storage.session`).
   - If whitelisted: immediately mark tab as **SAFE (`riskScore = 0`, `mlProbability = 0`, `reasons = ["Domain terverifikasi di Whitelist"]`)**, send telemetry to `service_worker.js`, and **abort all ML inference and DOM heuristic checks** to guarantee zero false positives on legitimate long URLs (e.g., Google Docs, Tokopedia product links, banking portals).
2. **Typosquatting Check (Short-Domain Safe):**
   - Compare `currentRegistrable` (and its normalized homograph form) against every entry in `whitelist_domains.json`.
   - Trigger **Typosquatting Alert** (`+65` risk points) if `Similarity >= 0.85` AND `Similarity < 1.0`.
   - *Rationale:* Prevents false positives on short domains (e.g., `dana.id` vs `sana.id` yields `0.75` < `0.85`, safely ignored; `tokopedla.com` vs `tokopedia.com` yields `0.89` $\ge 0.85$, caught).
3. **Combo-Squatting Check:**
   - Extract brand core tokens from `whitelist_domains.json` with length $\ge 4$ (e.g., `klikbca`, `mandiri`, `tokopedia`, `shopee`, `google`, `paypal`, `dana`).
   - Since the domain already passed the whitelist check as non-whitelisted, check if any brand token appears as a substring inside `location.hostname` (e.g., `promo-klikbca-resmi.com` or `verifikasi-dana-id.xyz`).
   - If matched, trigger **Combo-Squatting Alert** (`+55` risk points).

---

### 4.3 Feature 2: Blacklisted URLs & Abused Cloud Hosting Detection

Executed in both `service_worker.js` (pre-navigation) and `content_isolated.js`:

1. **O(1) Local Blacklist Lookup:**
   - Load `data/blacklist_domains.json` into a JavaScript `Set` upon startup.
   - Check both `location.hostname` and `currentRegistrable`. If matched, immediately trigger **Blacklisted Domain Alert** (`riskScore = 100`).
2. **Abused Cloud & Free Subdomain Check:**
   - Check if `location.hostname` ends with any suffix in `threat_rules.json -> abused_hosting_suffixes`:
     `[".pages.dev", ".vercel.app", ".workers.dev", ".netlify.app", ".firebaseapp.com", ".web.app", "sites.google.com", ".github.io", ".herokuapp.com", ".glitch.me"]`
   - Set flag `isAbusedHosting = true` (`+25` base risk points). When combined with a password/OTP input or brand keyword, total score crosses the blocking threshold immediately.

---

### 4.4 Feature 3: Fake Login, SPA Credential Harvesting & Hybrid ML Engine

Executed in `content_isolated.js` ONLY if the domain is **NOT whitelisted**:

1. **Dynamic DOM Monitoring (`MutationObserver`):**
   - Run initial scan on `document_idle`, AND attach a `MutationObserver` on `document.body` (`{ childList: true, subtree: true }`, debounced at `300ms`).
   - Re-evaluate whenever new `<input>` or `<form>` nodes are dynamically injected into the DOM (catches modern React/Vue SPAs and multi-step logins where `<input type="password">` appears only after clicking "Next").
2. **Credential & Brand Impersonation Heuristics:**
   - Detect password fields (`input[type="password"]`) or sensitive financial/OTP fields (`input[name*="otp" i]`, `input[name*="pin" i]`, `input[placeholder*="password" i]`, `input[placeholder*="sandi" i]`).
   - Check if `document.title` or visible `<h1>`/`<h2>` headings contain whitelisted brand names while on a non-whitelisted domain.
   - Check if `<form action="...">` points to a different external domain (`external_form_action = 1`), or if page uses unencrypted `http://`.
   - **DOM Risk Points:**
     - Sensitive input (`password`/`OTP`/`PIN`) on non-whitelisted HTTPS page: **`+35` points**
     - Sensitive input on unencrypted `http://` OR `<form action>` pointing to external domain OR brand keyword in `<title>`/`<h1>`/`<h2>`: **`+50` points**
3. **Guardrail 2 — Hybrid Machine Learning Scoring (`core/feature_extractor.js` + `core/ml_model.js`):**
   - Extract the exact **17-element numerical URL array** (defined in Section 5) via `extractFeatures(window.location.href)` and compute `mlProb = predictPhishingProbability(features)` using `score(features)` in `core/ml_model.js`.
   - Use ML probability as a weighted signal inside the **Hybrid Risk Score** (never as an unchecked sole hard-blocker, preventing false positives on benign deep URLs):
     - If `mlProb > 0.75`: add **`+45` points** (`"ML Model High Phishing Confidence"`)
     - Else if `mlProb >= 0.55`: add **`+20` points** (`"ML Model Moderate Suspicion"`)
4. **Composite Blocking Decision (`riskScore` capped at `100`):**
   - Sum all triggered risk points from Features 1, 2, 3, and ML:
     `riskScore = Math.min(100, typoPoints + comboPoints + blacklistPoints + hostingPoints + domPoints + mlPoints)`
   - Send full telemetry (`UPDATE_TAB_TELEMETRY`) to `service_worker.js` for popup display.
   - **Trigger Blocking Overlay & `REPORT_THREAT` when `riskScore >= 60` (or `isBlacklisted === true`).**

---

### 4.5 Feature 4: Cross-Feature State Correlation (Redirects & Drive-by Downloads)

Implemented in `background/service_worker.js` using **Stateful Tab Threat Correlation** to eliminate false positives on legitimate OAuth/SSO logins and normal archive downloads:

1. **Active Threat State Registry (`flaggedTabs`):**
   - Maintain an in-memory `Map` (persisted to `chrome.storage.session` so MV3 service worker restarts do not lose state):
     `flaggedTabs: Map<tabId, { url, hostname, threatType, reasons, riskScore, mlProbability, timestamp }>`
   - When `content_isolated.js` detects a threat (`riskScore >= 60`), it sends a `REPORT_THREAT` message to `service_worker.js`, which registers `sender.tab.id` into `flaggedTabs`.
   - Clear `flaggedTabs.delete(tabId)` when the user explicitly types a new URL in the address bar (`transitionType === "typed"` or `"auto_bookmark"`) or closes the tab (`chrome.tabs.onRemoved`).
2. **Drive-by Download Prevention (`chrome.downloads.onCreated`):**
   - **Rule A (State-Correlated Strict Block):** Check if `downloadItem.tabId` exists in `flaggedTabs`. If `true`, **immediately call `chrome.downloads.cancel(downloadItem.id)`** regardless of file extension (blocks `.zip`, `.rar`, `.iso`, `.pdf` archive smuggling from malicious pages).
   - **Rule B (Baseline Unflagged Guard):** Even if the tab is not yet flagged, immediately cancel the download if:
     - `downloadItem.url` starts with `blob:` or `data:` (HTML Smuggling technique), OR
     - `downloadItem.filename` ends with high-risk executable extensions (`.exe`, `.bat`, `.cmd`, `.scr`, `.vbs`, `.ps1`, `.msi`, `.apk`, `.jar`) AND the referring domain is NOT in `whitelist_domains.json`.
   - Increment `blockedDownloads` counter in `chrome.storage.local` and update badge alert when a download is blocked.
3. **Malicious Redirect Prevention (`chrome.webNavigation.onBeforeNavigate` & `onCommitted`):**
   - **State-Correlated Redirect Block:** If a navigation event occurs on a `tabId` currently inside `flaggedTabs`, and the transition is client/server-initiated (NOT `"typed"` or `"auto_bookmark"`), and the target hostname differs from the current hostname (and is not in `whitelist_domains.json`), block the redirect immediately.
   - *Benefit:* Legitimate OAuth/SSO flows (`accounts.google.com`, `login.microsoftonline.com`) are never added to `flaggedTabs`, ensuring zero interference with normal login redirects.

---

### 4.6 Feature 5: Browser Notification Spam Blocker (`content/content_main.js`)

Executed in `"world": "MAIN"` at `"run_at": "document_start"` before any webpage script runs:

1. Check if `window.location.hostname` (or its `eTLD+1`) is in a trusted list or check a synchronized flag from `content_isolated.js`.
2. Override `window.Notification.requestPermission`:
   ```javascript
   const originalRequestPermission = window.Notification.requestPermission.bind(window.Notification);
   window.Notification.requestPermission = function(callback) {
       // Auto-deny permission prompts on untrusted/non-whitelisted origins
       if (typeof callback === 'function') callback('denied');
       return Promise.resolve('denied');
   };
   ```
3. Also wrap `Notification.permission` getter to return `"denied"` on non-whitelisted domains to prevent aggressive spam scripts from looping permission requests, and notify `content_isolated.js` via `window.postMessage` to increment `blockedNotifications`.

---

## 5. MACHINE LEARNING FEATURE CONTRACT (17 FEATURES — PHIUSIIL UCI ID 967)

`core/feature_extractor.js` MUST compute and return an array of **17 numbers in this EXACT index order** (`features[0]` through `features[16]`) so it matches the trained Python Random Forest (`m2cgen`) model in `core/ml_model.js` 1:1:

| Index | Feature Name | Type | Exact Extraction Logic (Must Match Python 1:1) |
| :--- | :--- | :--- | :--- |
| `0` | `is_https` | `0 \| 1` | `urlStr.toLowerCase().startsWith('https://') ? 1 : 0` |
| `1` | `url_length` | `int` | `urlStr.length` (total length of URL string) |
| `2` | `hostname_length` | `int` | `hostname.length` (`parsed.host.toLowerCase()`, matching Python `urlparse.netloc`) |
| `3` | `url_dot_count` | `int` | Count of `'.'` in `urlStr` |
| `4` | `hyphen_count` | `int` | Count of `'-'` in `urlStr` |
| `5` | `at_count` | `int` | Count of `'@'` in `urlStr` |
| `6` | `question_count` | `int` | Count of `'?'` in `urlStr` |
| `7` | `equals_count` | `int` | Count of `'='` in `urlStr` |
| `8` | `slash_count` | `int` | Count of `'/'` in `urlStr` |
| `9` | `digit_count` | `int` | Count of numeric digits (`0-9`) in `urlStr` |
| `10` | `digit_ratio` | `float` | `digit_count / Math.max(urlStr.length, 1)` |
| `11` | `hostname_dot_count` | `int` | Count of `'.'` in `hostname` |
| `12` | `hostname_entropy` | `float` | Shannon entropy $H(X) = -\sum p(x_i) \log_2 p(x_i)$ computed over `hostname` characters |
| `13` | `url_entropy` | `float` | Shannon entropy $H(X) = -\sum p(x_i) \log_2 p(x_i)$ computed over `urlStr` characters |
| `14` | `is_ip_address` | `0 \| 1` | `1` if `hostname` matches `/^\d{1,3}(\.\d{1,3}){3}$/`, else `0` |
| `15` | `has_sensitive_keyword` | `0 \| 1` | `1` if `urlStr.toLowerCase()` includes any of `['login', 'verify', 'update', 'secure', 'account', 'banking', 'signin']`, else `0` |
| `16` | `is_risky_tld_or_hosting` | `0 \| 1` | `1` if `hostname` ends with any of `['.xyz', '.top', '.click', '.tk', '.ml', '.ga', '.cf', '.pages.dev', '.vercel.app', '.workers.dev']`, else `0` |

### ML Inference Wrapper Interface (`core/ml_model.js`)

`core/ml_model.js` already contains `function score(input)` generated by `m2cgen`, which returns a 2-element array `[prob_benign, prob_phishing]`. Ensure `predictPhishingProbability(features)` is defined (either appended at the bottom of `core/ml_model.js` without modifying `score(input)`, or placed inside `core/feature_extractor.js`):

```javascript
function predictPhishingProbability(features) {
    if (typeof score !== 'function') return 0.0;
    const result = score(features);
    // m2cgen RandomForestClassifier returns [prob_class_0_benign, prob_class_1_phishing]
    return Array.isArray(result) ? Number(result[1]) || 0.0 : Number(result) || 0.0;
}
```

---

## 6. INTERNAL MESSAGE PASSING CONTRACT

All communication between scripts must adhere to these exact JSON payloads:

1. **Content Script $\rightarrow$ Service Worker (`UPDATE_TAB_TELEMETRY`):**
   Sent after every scan (safe, whitelisted, suspicious, or blocked) so the popup always displays live metrics:
   ```json
   {
     "type": "UPDATE_TAB_TELEMETRY",
     "payload": {
       "url": "https://example.com",
       "hostname": "example.com",
       "registrableDomain": "example.com",
       "status": "SAFE_WHITELISTED | SAFE | SUSPICIOUS | THREAT_BLOCKED",
       "threatType": "NONE | TYPOSQUATTING | COMBO_SQUATTING | BLACKLIST | FAKE_LOGIN_ML | HYBRID_THREAT",
       "reasons": ["ML Model High Phishing Confidence (94.2%)", "Sensitive password input detected"],
       "riskScore": 80,
       "mlProbability": 0.942
     }
   }
   ```
2. **Content Script $\rightarrow$ Service Worker (`REPORT_THREAT`):**
   Triggered when `riskScore >= 60` or `isBlacklisted === true`. Registers `sender.tab.id` into `flaggedTabs` for Feature 4 enforcement and increments `blockedPages`.
3. **Popup $\rightarrow$ Service Worker (`GET_CURRENT_TAB_STATUS`):**
   Requests the telemetry object of the currently active tab, global protection toggle states (`featuresEnabled`), and lifetime stats (`blockedPages`, `blockedDownloads`, `blockedNotifications`).
4. **Content Script / Popup $\rightarrow$ Service Worker (`TEMP_ALLOW_DOMAIN` & `ADD_USER_WHITELIST`):**
   - `TEMP_ALLOW_DOMAIN`: Triggered when user clicks *"Proceed Anyway (Trust for this session)"* on the Shadow DOM warning screen. Removes `tabId` from `flaggedTabs` and adds `hostname` to `chrome.storage.session`.
   - `ADD_USER_WHITELIST`: Triggered from Popup button *"Whitelist This Domain"*. Saves `registrableDomain` to `userWhitelist` in `chrome.storage.local` and clears `flaggedTabs` for the current tab.

---

## 7. UI & UX SPECIFICATIONS

### 7.1 Shadow DOM Blocking Overlay (`content/content_isolated.js`)
- Inject a host `<div id="phishguard-root"></div>` appended to `document.documentElement`.
- Attach a closed shadow root (`host.attachShadow({ mode: 'closed' })`) with `position: fixed; inset: 0; z-index: 2147483647;`.
- **Visual Design:** High-contrast dark crimson backdrop (`rgba(15, 23, 42, 0.96)`), crisp warning card (`#1e293b` with `#ef4444` border), clear title (**"PhishGuard Security Alert: Threat Blocked"**), badge showing **Composite Risk Score (`XX / 100`)** and **ML Confidence (`XX.X%`)**, bulleted breakdown of `reasons[]`, primary button (**"Back to Safety"** $\rightarrow$ navigates to `about:blank` or `history.back()`), and secondary muted link (**"Proceed anyway (Not recommended)"**).

### 7.2 Extension Popup (`ui/popup.html`, `ui/popup.css`, & `ui/popup.js`)
- Width: `360px`, modern dark slate cybersecurity theme.
- **Header:** PhishGuard logo/title + Global Master Switch.
- **Current Page Security Card:**
  - Displays `registrableDomain` + status badge:
    - `SAFE (WHITELISTED)` (emerald green)
    - `SAFE` (green)
    - `SUSPICIOUS` (amber, `riskScore` 30–59)
    - `THREAT BLOCKED` (crimson red, `riskScore >= 60`)
  - **Score Metrics Row:** Displays **Risk Score (`0–100`)** and **ML Phishing Probability (`0.0%–100.0%`)** (shows `Bypassed (Whitelisted)` when whitelisted).
  - **Detection Breakdown Box:** Bulleted list of active `reasons[]` explaining why the page scored as it did (e.g., ML score, DOM login check, Typosquatting similarity, or Whitelist verification).
  - **Quick Action Button:** **"Whitelist This Domain"** button (turns into *"Whitelisted ✓"* if already trusted) so users can manually trust legitimate sites.
- **Counters Grid (3 cards):**
  - `Phishing Blocked`
  - `Downloads Stopped`
  - `Notif Spam Blocked`
- **Feature Toggles:** Individual switches saved in `chrome.storage.local` for:
  1. Typosquatting & Brand Guard
  2. Blacklist & Cloud Abuse Shield
  3. Fake Login & Hybrid ML Scanner
  4. Auto-Cancel Downloads & Redirects
  5. Notification Spam Blocker

---

## 8. SEQUENTIAL AI EXECUTION PLAN (PHASED PROMPTS)

Execute implementation strictly in the following order. Verify each phase in Chrome (`chrome://extensions` $\rightarrow$ *Load Unpacked*) before proceeding to the next:

- **PHASE 1: Project Skeleton & Data Files**
  - Create directory structure, `manifest.json`, `data/whitelist_domains.json` (populate with top 50 global & Indonesian domains: `google.com`, `klikbca.com`, `bankmandiri.co.id`, `bri.co.id`, `bni.co.id`, `tokopedia.com`, `shopee.co.id`, `dana.id`, `ovo.id`, `gojek.com`, `grab.com`, `github.com`, `microsoft.com`, etc.), `data/blacklist_domains.json` (populate with 20 sample test phishing domains), and `data/threat_rules.json`.
- **PHASE 2: Core Utilities & Feature Extractor**
  - Implement `core/utils.js` (eTLD+1 parser, homograph normalizer, Levenshtein ratio) and `core/feature_extractor.js` (15 features) + `core/ml_model.js` (fallback interface).
- **PHASE 3: Feature 3, 17-Feature Extractor Upgrade, Hybrid ML & Shadow DOM Overlay**
  - Upgrade `core/feature_extractor.js` to return the **exact 17 numerical features** from Section 5 (synced 1:1 with the PhiUSIIL UCI ID 967 Python script).
  - Connect `predictPhishingProbability(features)` to the existing `score(input)` inside `core/ml_model.js` (**DO NOT overwrite or modify `score(input)`**).
  - Implement **Guardrail 1 (Whitelist Bypass)** before ML/DOM checks and **Guardrail 2 (Hybrid Risk Scoring + `MutationObserver` SPA/multi-step login detector)** inside `content/content_isolated.js`.
  - Render the Shadow DOM warning overlay when `riskScore >= 60` and emit `UPDATE_TAB_TELEMETRY` / `REPORT_THREAT` messages.
- **PHASE 4: Background Service Worker, Feature 4 State Correlation & Feature 5 Blocker**
  - Implement `background/service_worker.js` with `flaggedTabs` session map, `Set` blacklist lookup, `chrome.downloads.onCreated` interceptor (Rule A state-correlated block & Rule B baseline HTML smuggling/executable block), `chrome.webNavigation` redirect guard, and telemetry/whitelist storage handlers.
  - Implement `content/content_main.js` (`Notification.requestPermission` override in `MAIN` world) and connect the blocked notification counter.
- **PHASE 5: Interactive Telemetry Popup Dashboard**
  - Implement `ui/popup.html`, `ui/popup.css`, and `ui/popup.js` connected to `chrome.storage.local` and `service_worker.js`, displaying live `riskScore`, `mlProbability`, `reasons[]` breakdown, Whitelist status/manual whitelist button, blocked counters, and feature toggles.

---

## 9. VERIFICATION & ACCEPTANCE TEST SUITE

Upon completing Phase 5, verify all 9 test cases pass:

1. **TC-01 (Typosquatting Ratio):** Navigate to simulated `tokopedla.com` $\rightarrow$ Blocked (`Similarity = 0.89 >= 0.85`).
2. **TC-02 (Short Domain False Positive Check):** Navigate to `sana.id` or `data.id` $\rightarrow$ Allowed (`Similarity = 0.75 < 0.85`).
3. **TC-03 (Combo-Squatting):** Navigate to simulated `promo-klikbca-resmi.com` $\rightarrow$ Blocked (Brand token `klikbca` detected).
4. **TC-04 (Abused Cloud Hosting + Fake Login):** Open a local mock HTML page hosted on a simulated `.pages.dev` origin containing `<input type="password">` $\rightarrow$ Blocked.
5. **TC-05 (SPA Dynamic Password Field):** Open a local HTML page that injects `<input type="password">` via `setTimeout` after 2 seconds $\rightarrow$ `MutationObserver` catches injection and triggers scan.
6. **TC-06 (State-Correlated Download Block):** On a tab flagged by TC-01/TC-03, trigger a download of `invoice.zip` $\rightarrow$ `service_worker.js` cancels download immediately (`chrome.downloads.cancel`).
7. **TC-07 (HTML Smuggling Block):** On any non-whitelisted tab, trigger a download via `URL.createObjectURL(new Blob(...))` $\rightarrow$ Cancelled immediately.
8. **TC-08 (Notification Spam Block):** On a non-whitelisted page calling `Notification.requestPermission()`, verify the promise resolves to `"denied"` silently without showing Chrome's native permission prompt.
9. **TC-09 (Whitelist Bypass False-Positive Guard):** Navigate to a long URL on a whitelisted domain (e.g., `https://www.google.com/search?q=login+verify+secure+account+banking+123456789`) $\rightarrow$ Bypassed immediately (`riskScore = 0`, `SAFE (WHITELISTED)`), zero false-positive block.