const fs = require('fs');
const src = fs.readFileSync('phishguard-extension/background/service_worker.js', 'utf8');
const mlSrc = fs.readFileSync('phishguard-extension/core/ml_model.js', 'utf8');

let pass = 0, fail = 0;
function check(label, cond) {
  if (cond) { console.log('OK   ' + label); pass++; }
  else { console.log('FAIL ' + label); fail++; }
}

check('ml_model.js untouched (Auto-generated header)', mlSrc.startsWith('// Auto-generated Random Forest'));
check('UPDATE_TAB_TELEMETRY handler', src.includes('UPDATE_TAB_TELEMETRY'));
check('REPORT_THREAT handler', src.includes('REPORT_THREAT'));
check('GET_CURRENT_TAB_STATUS handler', src.includes('GET_CURRENT_TAB_STATUS'));
check('TEMP_ALLOW_DOMAIN handler', src.includes('TEMP_ALLOW_DOMAIN'));
check('ADD_USER_WHITELIST handler', src.includes('ADD_USER_WHITELIST'));
check('SET_FEATURE_TOGGLE handler', src.includes('SET_FEATURE_TOGGLE'));
check('NOTIFICATION_BLOCKED handler', src.includes('NOTIFICATION_BLOCKED'));
check('flaggedTabs Map declared', src.includes('const flaggedTabs = new Map()'));
check('chrome.storage.session used', src.includes('chrome.storage.session'));
check('chrome.downloads.onCreated listener', src.includes('chrome.downloads.onCreated'));
check('chrome.downloads.cancel called', src.includes('chrome.downloads.cancel'));
check('Rule A comment', src.includes('Rule A'));
check('Rule B comment', src.includes('Rule B'));
check('blob: smuggling check', src.includes("startsWith('blob:')"));
check('data: smuggling check', src.includes("startsWith('data:')"));
check('HIGH_RISK_EXTENSIONS declared', src.includes('HIGH_RISK_EXTENSIONS'));
check('webNavigation.onCommitted listener', src.includes('webNavigation.onCommitted'));
check('tabs.onRemoved listener', src.includes('tabs.onRemoved'));
check('clearThreat on typed navigation', src.includes("=== 'typed'"));
check('about:blank redirect block', src.includes("'about:blank'"));
check('persistFlaggedTabs function', src.includes('persistFlaggedTabs'));
check('flaggedTabs.has used', src.includes('flaggedTabs.has'));
check('blockedDownloads counter', src.includes('blockedDownloads'));
check('initialize() called at bottom', src.includes('initialize()'));

const manifest = JSON.parse(fs.readFileSync('phishguard-extension/manifest.json', 'utf8'));
check('MV3 manifest_version', manifest.manifest_version === 3);
check('SW path in manifest', manifest.background.service_worker === 'background/service_worker.js');

console.log('\nResults: ' + pass + ' passed, ' + fail + ' failed');
if (fail > 0) process.exit(1);
