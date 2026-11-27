# AI AGENT IMPLEMENTATION BLUEPRINT: PHISHGUARD VISUALIZER

> **DIRECTIVE FOR AI CODING AGENT:**
> Treat this document as the single source of truth (Master Specification) for building the **PhishGuard Visualizer** web application inside `phishguard-visualizer/`. Execute the implementation strictly phase by phase (Phase 1 through Phase 7). Do not introduce external bundlers (Webpack, Vite, Rollup) or frontend frameworks (React, Vue, Tailwind).
>
> **CRITICAL PROTECTION RULE FOR `../phishguard-extension/`:**
> **DO NOT modify, overwrite, or delete any file inside `../phishguard-extension/`** (especially `core/ml_model.js`). All visualizer files live strictly inside `phishguard-visualizer/` and read/import from `../phishguard-extension/` in read-only mode (or via a static generated JSON artifact inside `phishguard-visualizer/data/`).

---

## 1. PROJECT VISION & DUAL-AUDIENCE MODES

**PhishGuard Visualizer** is an interactive learning hub and live testing playground designed to:
1. Help the author deeply understand both the **Chrome Extension MV3 architecture** and the **8 underlying security/ML algorithms** of PhishGuard.
2. Provide a clean, jargon-managed presentation tool for **non-technical teammates** so they can understand the system flow and write accurate documentation/reports.

### Global Controls (Always Accessible in Top Bar)
1. **Audience Mode Toggle (`Presentation` | `Dev / Deep-Dive`):**
   - **Presentation Mode:** Hides raw array indices, AST thresholds, and JSON message schemas; displays plain-language conceptual analogies, high-level verdicts, and report-ready summaries.
   - **Dev / Deep-Dive Mode:** Reveals exact 17-feature vector indices (`input[0]`–`input[16]`), exact threshold conditions (`<= 4.19017...`), runtime Chrome message payloads, DP cell formulas, and a technical note highlighting where `../phishguard-extension/core/feature_extractor.js` currently returns 15 features while `core/ml_model.js` expects the 17-feature PhiUSIIL contract.
2. **Language Toggle (`ID` | `EN`):**
   - Instant client-side i18n dictionary switching all UI labels, titles, explanations, and step descriptions between **Bahasa Indonesia** (preserving standard technical terms like *Typosquatting*, *Random Forest*, *Shadow DOM*) and **English**.

---

## 2. DESIGN SYSTEM & AESTHETIC RULES

- **Aesthetic Direction:** Minimalist Monochrome Security Lab — clean, crisp, editorial, zero visual noise, no decorative icon spam.
- **Color Palette:**
  - Primary Background: `#09090B` (Deep Obsidian Black)
  - Elevated Surface / Cards: `#111114` and `#18181B`
  - Hairline Borders: `#27272A`
  - Primary Text: `#FAFAFA` (Crisp White)
  - Secondary / Muted Text: `#A1A1AA` and `#71717A`
  - Semantic Accents *(used strictly for security verdicts, active tree paths, and risk indicators)*:
    - Safe / Whitelisted: `#10B981` (Muted Emerald)
    - Suspicious / Warning: `#F59E0B` (Amber)
    - Threat / Blocked: `#EF4444` (Crimson)
- **Typography:**
  - UI & Headings: `'Poppins', -apple-system, BlinkMacSystemFont, sans-serif` (loaded via Google Fonts `<link>` with clean system fallback)
  - Code, URLs, Matrices, & Feature Vectors: `'JetBrains Mono', ui-monospace, monospace`
- **Layout Strategy (Hybrid):**
  - **Top Navigation Bar:** Brand mark (`PhishGuard // Visualizer`), 4 View Tabs (`Architecture`, `Pipeline Simulator`, `ML Forest (50 Trees)`, `Algorithm Lab`), plus `Mode` (`Presentation` / `Dev`) and `Lang` (`ID` / `EN`) toggles.
  - **Scrollytelling Inside Architecture View:** Smooth vertical step-by-step walkthrough paired with a sticky interactive MV3 runtime diagram.
  - **Dashboard / Lab Layout Inside Simulator, ML Forest, & Algorithm Lab:** Clean split-pane cards with generous whitespace.
  - **On-Demand Code Inspector (Optional Drawer):** Every module includes a subtle `"Inspect Source Code"` button. Source code is **never** shown inline by default; clicking opens a clean slide-over drawer displaying the relevant syntax-highlighted snippet from `../phishguard-extension/`.

---

## 3. DIRECTORY & FILE STRUCTURE

```text
PhishGuard Visualized/
├── phishguard-extension/               # EXISTING EXTENSION (READ-ONLY)
└── phishguard-visualizer/              # NEW VISUALIZER WEB APP
    ├── index.html                      # Single-page shell, topbar, view containers, code drawer
    ├── css/
    │   ├── tokens.css                  # Monochrome palette, Poppins/Mono typography, spacing
    │   ├── layout.css                  # Topbar, split panes, sticky scrollytelling, drawer
    │   └── components.css              # Cards, SVG graph styles, DP grid, Popup & Overlay replicas
    ├── data/
    │   ├── forest_trees.json           # Generated once (read-only parse of ml_model.js 50 trees)
    │   └── i18n.js                     # Full ID / EN translation dictionary (Presentation + Dev copy)
    ├── scripts/
    │   └── extract_trees.mjs           # Node utility to parse ../phishguard-extension/core/ml_model.js -> data/forest_trees.json
    └── js/
        ├── app.js                      # State store (URL, mode, lang, activeTab), router, event bus
        ├── engine/
        │   ├── feature_extractor_17.js # Exact 17-feature PhiUSIIL extractor (Section 5 contract)
        │   ├── pipeline_runner.js      # Runs 6-stage PhishGuard evaluation + real score(input)
        │   └── code_snippets.js        # Curated snippets + line references from ../phishguard-extension/
        ├── views/
        │   ├── architecture_view.js    # Scrollytelling + interactive MV3 diagram + 3 browser event simulators
        │   ├── pipeline_view.js        # Live URL/DOM playground + 6-stage stepper + Popup & Shadow DOM replicas
        │   ├── ml_forest_view.js       # 50-tree voting matrix, 17-feature breakdown, interactive SVG Tree Graph
        │   └── algo_lab_view.js        # Levenshtein DP matrix, Shannon Entropy chart, Homograph & eTLD+1 lab
        └── components/
            └── code_drawer.js          # Optional slide-over code inspector
```

---

## 4. TECHNICAL CONTRACTS & DATA SYNC

### 4.1 17-Feature Contract (`js/engine/feature_extractor_17.js`)
Must implement the **exact 17 numerical features** required by `../phishguard-extension/core/ml_model.js` (`score(input)`) as defined in `ai_blueprint_phishguard_extension.md` Section 5:
- `[0] is_https`, `[1] url_length`, `[2] hostname_length`, `[3] url_dot_count`, `[4] hyphen_count`, `[5] at_count`, `[6] question_count`, `[7] equals_count`, `[8] slash_count`, `[9] digit_count`, `[10] digit_ratio`, `[11] hostname_dot_count`, `[12] hostname_entropy`, `[13] url_entropy`, `[14] is_ip_address`, `[15] has_sensitive_keyword`, `[16] is_risky_tld_or_hosting`.
- Also imports `../phishguard-extension/core/utils.js` for `getRegistrableDomain`, `normalizeDomain`, `levenshteinDistance`, and `getLevenshteinSimilarity`.
- Loads `../phishguard-extension/data/whitelist_domains.json`, `blacklist_domains.json`, and `threat_rules.json` via `fetch()` (with graceful fallback if opened without server, though standard local HTTP server is recommended).

### 4.2 Static 50-Tree Extraction (`scripts/extract_trees.mjs`)
- Parses `../phishguard-extension/core/ml_model.js` (`var0` through `var49`) into a clean JSON array of 50 decision tree objects:
  - Internal node: `{ feature: number, threshold: number, left: Node, right: Node }` (`<=` goes `left`, `else` goes `right`)
  - Leaf node: `{ leaf: [probBenign, probPhishing] }`
- Also precomputes **global feature split frequency** across all 50 trees (`featureImportance[0..16]`) so the Feature Breakdown Bar can show both the current input value and how heavily the Random Forest relies on each feature.
- **Verification rule:** Running the extracted 50-tree evaluator on any input vector must match `score(input)` from `core/ml_model.js` within floating-point tolerance (`< 1e-9`).

---

## 5. PHASED IMPLEMENTATION PLAN (PHASE 1 – PHASE 7)

Each phase below is self-contained. Complete and verify each phase before moving to the next.

---

### PHASE 1: Tree Extractor Script & Visualizer Foundation
**Goal:** Establish the `phishguard-visualizer/` workspace, design tokens, monochrome shell, and extract the 50 Random Forest trees from `core/ml_model.js` into `data/forest_trees.json`.

**Tasks:**
1. Create `phishguard-visualizer/scripts/extract_trees.mjs` (Node.js ES module, zero npm dependencies):
   - Read `../phishguard-extension/core/ml_model.js`.
   - Parse the 50 `if/else` decision trees (`var0`..`var49`) into JSON `{ trees: [...], featureSplitCounts: [...] }`.
   - Write output to `phishguard-visualizer/data/forest_trees.json`.
   - Run an inline self-test comparing `score(testInput)` vs averaging the 50 parsed trees × `0.02` on at least 5 sample vectors to verify 0.000000 discrepancy.
2. Create `css/tokens.css`, `css/layout.css`, and `css/components.css` implementing the `#09090B` / `#FAFAFA` monochrome aesthetic, `Poppins` + `JetBrains Mono` typography, responsive split-panes, and minimal badges.
3. Create `index.html` with:
   - Top bar: Logo/title, 4 view tabs (`Architecture`, `Pipeline Simulator`, `ML Forest`, `Algorithm Lab`), Audience Mode switch (`Presentation` / `Dev`), Language switch (`ID` / `EN`).
   - Direct `<script src="../phishguard-extension/core/utils.js"></script>` and `<script src="../phishguard-extension/core/ml_model.js"></script>`.
   - Module entry `<script type="module" src="js/app.js"></script>`.
4. Create `data/i18n.js` (core navigation & shared labels for `ID` and `EN`) and `js/app.js` (reactive state store + tab router).

**Verification:**
- `node phishguard-visualizer/scripts/extract_trees.mjs` exits 0 and confirms 50 trees parsed with exact parity against `score(input)`.
- Opening `phishguard-visualizer/index.html` via local HTTP server renders the clean monochrome shell with working Tab, Mode, and Language toggles and zero console errors.

---

### PHASE 2: Core 17-Feature Engine & 6-Stage Pipeline Runner
**Goal:** Build the live client-side analysis engine that powers both the Pipeline Simulator and the ML Forest Explorer.

**Tasks:**
1. Create `js/engine/feature_extractor_17.js`:
   - Implement the exact 17-feature PhiUSIIL extractor (`Section 5` of `ai_blueprint_phishguard_extension.md`).
   - Return `{ features: number[17], metadata: [...] }` where each metadata item contains `{ index, name, value, descriptionID, descriptionEN, formula }`.
2. Create `js/engine/pipeline_runner.js`:
   - Load `whitelist_domains.json`, `blacklist_domains.json`, and `threat_rules.json` from `../phishguard-extension/data/`.
   - Execute and record the 6 sequential stages for any `(url, optionalHtmlString)` input:
     - **Stage 1:** `O(1)` Whitelist & Blacklist Set Lookup (including Guardrail 1 Whitelist Bypass).
     - **Stage 2:** `eTLD+1` Extraction, Homograph Normalization, & Typosquatting Similarity (`>= 0.85`).
     - **Stage 3:** Shannon Entropy & Abused Hosting / Risky TLD Heuristics.
     - **Stage 4:** 17-Feature Extraction + optional DOM inspection (`input[type="password"]`, external form `action`, suspicious script patterns).
     - **Stage 5:** Real `score(features)` ML Inference + 50-Tree individual trace (`walkTree(tree, features)` returning the exact traversed node path and leaf vote for each of the 50 trees).
     - **Stage 6:** Composite Risk Score (`0–100`) & Final Verdict (`SAFE_WHITELISTED`, `SAFE`, `SUSPICIOUS`, `THREAT_BLOCKED`) with `reasons[]`.
3. Provide 6 curated **Preset Test Cases** (e.g., `https://klikbca.com` Whitelisted, `https://klikbc4-login.xyz/verify` Typosquat+RiskyTLD, `http://192.168.1.10/signin` IP+HTTP, `https://tokopedla.com` Typo, `https://dana.id` vs `sana.id` Short-Domain Guardrail, `https://my-app.pages.dev/update-account` Abused Hosting).

**Verification:**
- Running `pipeline_runner.js` on all 6 presets produces accurate stage-by-stage traces, valid 17-element vectors, and `mlProbability` matching `window.score(features)[1]`.

---

### PHASE 3: Architecture & Request Lifecycle View (Scrollytelling + Event Simulators)
**Goal:** Help both the author and non-technical teammates understand what happens inside Chrome MV3 from the moment a user opens a URL.

**Tasks:**
1. Create `js/views/architecture_view.js`:
   - **Scrollytelling Section (Left narrative steps + Right sticky interactive MV3 Diagram):**
     - Step 1: User navigates to URL (`webNavigation` / `document_start`).
     - Step 2: `content_main.js` (`world: "MAIN"`) intercepts `Notification` API before page scripts run.
     - Step 3: `content_isolated.js` (`world: "ISOLATED"`) extracts DOM/URL features, runs `utils.js` + `ml_model.js`, and isolates UI via closed Shadow DOM.
     - Step 4: `service_worker.js` receives `UPDATE_TAB_TELEMETRY` / `REPORT_THREAT`, updates `flaggedTabs` Map, enforces Download & Redirect rules.
     - Step 5: `popup.js` queries `GET_CURRENT_TAB_STATUS` to render live badge & counters.
     - Clicking or scrolling to any step highlights the active layer and animates the message arrow (`window.postMessage`, `chrome.runtime.sendMessage`) on the diagram.
   - **Interactive Browser Event Simulators (3 Triggerable Scenarios):**
     1. *Simulasi Download File `.exe` / HTML Smuggling:* Shows `flaggedTabs` lookup + Rule A/B trigger + `chrome.downloads.cancel()`.
     2. *Simulasi Fake Notification Prompt:* Executes a mock `Notification.requestPermission()` call and shows `content_main.js` returning `'denied'` and forwarding `NOTIFICATION_BLOCKED` to `service_worker.js`.
     3. *Simulasi DOM Login Form Injection:* Injects a mock `<form action="https://evil.xyz"><input type="password">` and shows `MutationObserver` / DOM inspection flagging `FAKE_LOGIN_ML`.
   - Adapt copy cleanly between `Presentation Mode` (conceptual analogies) and `Dev Mode` (exact API names & JSON message contracts).

**Verification:**
- Scrolling/clicking through all 5 lifecycle steps updates the sticky MV3 diagram smoothly.
- All 3 event simulators execute visibly, log the intercepted event, and increment simulated counters.

---

### PHASE 4: Multi-Layer Pipeline Simulator & Extension UI Replicas
**Goal:** Build the live URL/DOM testing playground with animated 6-stage scanning and authentic PhishGuard UI replicas.

**Tasks:**
1. Create `js/views/pipeline_view.js`:
   - **Input Panel:** URL input bar, Preset dropdown, optional collapsible HTML/DOM snippet textarea, `"Run Scan"` button, and `"Step-by-Step"` vs `"Instant"` toggle.
   - **6-Stage Animated Pipeline Stepper:** Sequentially lights up Stages 1–6, showing pass/bypass/flag status, execution time (ms), and exact reason strings. If Stage 1 Whitelist hits, visually demonstrates Guardrail 1 short-circuiting Stages 2–5.
   - **Authentic PhishGuard UI Replicas (Side-by-Side):**
     - **Chrome Toolbar & `360px` Popup Replica:** Styled faithfully after `../phishguard-extension/ui/popup.html` and `popup.css`, dynamically displaying `registrableDomain`, status badge, Risk Score, ML Probability, `reasons[]`, and interactive `"Whitelist This Domain"` button.
     - **Shadow DOM Blocking Overlay Preview:** Interactive miniature/modal preview of the `#phishguard-root` closed Shadow DOM warning screen when `riskScore >= 60`, with working `"Back to Safety"` and `"Proceed Anyway (Session Allow)"` simulation buttons.

**Verification:**
- Testing a whitelisted URL short-circuits at Stage 1 and shows `SAFE (WHITELISTED)` in the Popup replica.
- Testing a phishing URL triggers `THREAT BLOCKED`, populates `reasons[]`, and activates the Shadow DOM warning overlay preview.

---

### PHASE 5: Random Forest ML Explorer (50 Trees, 17 Features, Voting Matrix)
**Goal:** Deliver deep, crystal-clear visual insight into `core/ml_model.js` without altering it.

**Tasks:**
1. Create `js/views/ml_forest_view.js` consuming `data/forest_trees.json` and the active URL's 17-feature vector:
   - **1. 50-Tree Ensemble Voting Matrix:**
     - Clean 10×5 grid representing Trees `#0` to `#49`.
     - Each cell displays its tree index and vote (`Benign` vs `Phishing` probability), color-coded subtly, plus the exact aggregation formula bar: `Sum(50 vectors) × 0.02 = Final Probability`.
     - Clicking any cell in the 10×5 grid selects that tree in the Tree Graph below.
   - **2. Interactive SVG Decision Tree Graph:**
     - Renders the selected tree (`Tree #0`–`#49`) as a clean top-down SVG node-edge diagram with zoom/pan or fit-to-view.
     - **Active Path Highlighting:** The exact root-to-leaf path taken by the current URL's 17-feature vector glows in crisp white/semantic accent, showing at each split node: `featureName (input[i]) = value <= threshold ? TRUE (Left) : FALSE (Right)`.
     - Hovering/clicking any node inspects its exact threshold and sample condition.
   - **3. 17-Feature Extraction & Importance Breakdown Bar:**
     - Horizontal bar chart listing all 17 features (`f[0]`–`f[16]`): current extracted value for the tested URL, whether it was used along the active tree's path, and its global split frequency across the 50 trees.
     - In `Dev Mode`, includes a clear diagnostic callout noting that `../phishguard-extension/core/feature_extractor.js` currently outputs 15 features while `core/ml_model.js` uses these 17 features.

**Verification:**
- Selecting any of the 50 trees renders a valid SVG tree with zero overlapping text and highlights one continuous path from root to leaf.
- The sum of the 50 tree votes × `0.02` matches `score(features)[1]` exactly.

---

### PHASE 6: Interactive Algorithm Lab (Levenshtein, Shannon Entropy, Homograph & eTLD+1)
**Goal:** Provide dedicated interactive math & string playgrounds for the core algorithms listed in `catatan.md`.

**Tasks:**
1. Create `js/views/algo_lab_view.js` with 3 focused sub-labs:
   - **Lab A — Levenshtein Distance & Normalized Similarity:**
     - Two editable string inputs (default: `tokopedla.com` vs `tokopedia.com`, plus quick presets like `dana.id` vs `sana.id`).
     - Interactive **2D Dynamic Programming Matrix** $D[i][j]$ showing edit operations (Match, Insert, Delete, Substitute) and highlighting the optimal backtrace path.
     - Interactive **Similarity Threshold Slider** (`0.50`–`0.95`, default `0.85`) demonstrating how `>= 0.85` catches `tokopedla.com` (`0.92`) while preventing false positives on short domains like `dana.id` vs `sana.id` (`0.75`).
   - **Lab B — Shannon Entropy Calculator:**
     - Editable string input (URL or hostname).
     - Character frequency bar chart ($p(x_i)$) + step-by-step summation table of $-p(x_i)\log_2 p(x_i)$ + visual DGA/randomness gauge.
   - **Lab C — Punycode, Homograph Normalizer & eTLD+1 Parser:**
     - Live input showing character-by-character transformation (`vv→w`, `rn→m`, `0→o`, `1→i`, `l→i`, `@→a`, `xn--` Punycode flag).
     - Visual segment breakdown of `subdomain | brand | eTLD` handling multi-part ccTLDs (`.co.id`, `.ac.id`, `.go.id`, `.co.uk`).

**Verification:**
- Editing strings in any lab updates the DP matrix, entropy bars, and normalized domain in real time (< 16ms).

---

### PHASE 7: On-Demand Code Inspector, Polish & End-to-End QA
**Goal:** Wire up the optional source code drawer, refine bilingual (`ID`/`EN`) and dual-mode (`Presentation`/`Dev`) copy, and run full verification.

**Tasks:**
1. Create `js/engine/code_snippets.js` and `js/components/code_drawer.js`:
   - Store verified, line-accurate snippets from `../phishguard-extension/` (`utils.js`, `feature_extractor.js`, `ml_model.js` wrapper, `content_main.js`, `content_isolated.js`, `service_worker.js`, `popup.js`).
   - Connect `"Inspect Source Code"` buttons across all 4 views to open the slide-over drawer with clean monochrome syntax highlighting and file path badges.
2. Complete `data/i18n.js` audit: verify zero untranslated strings when toggling `ID` ↔ `EN` and clear conceptual vs technical differentiation when toggling `Presentation` ↔ `Dev`.
3. Final QA:
   - Test across desktop and tablet viewports.
   - Verify zero console errors, zero external runtime dependencies, and zero modifications to `../phishguard-extension/`.

**Verification:**
- Complete walkthrough of all 4 tabs in both `ID` and `EN`, both `Presentation` and `Dev` modes, with `ml_model.js` live inference working end-to-end.
