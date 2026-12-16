/**
 * Pure audit engine for Chrome Extension manifest.json (MV3 compliance,
 * over-permission detection, CWS Privacy tab justification preview, CSV/TSV export).
 * Zero external dependencies. Runs 100% locally.
 */

export const STORAGE_KEY = 'cws_manifest_auditor_state_v1';

export const RISK_ORDER = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3
};

export const SAMPLE_MANIFEST_JSON = JSON.stringify(
  {
    manifest_version: 2,
    name: 'Tab Clipper Pro',
    version: '1.4.0',
    description: 'Clips web articles and syncs snippets to local notes.',
    browser_action: {
      default_title: 'Clip current page'
    },
    background: {
      scripts: ['background.js'],
      persistent: true
    },
    content_security_policy: "script-src 'self'; object-src 'self'",
    permissions: [
      '<all_urls>',
      'tabs',
      'cookies',
      'history',
      'clipboardRead',
      'webRequestBlocking',
      'storage'
    ]
  },
  null,
  2
);

const SENSITIVE_PERMISSION_RULES = {
  debugger: {
    riskLevel: 'CRITICAL',
    alternative: 'Remove from production manifest; keep debugger tooling in local dev builds only.',
    justification: 'Required only for inspecting Chrome DevTools Protocol targets during active user-triggered debugging sessions; no browsing data is collected or transmitted.'
  },
  cookies: {
    riskLevel: 'HIGH',
    alternative: 'Use extension-scoped chrome.storage.local or narrow host_permissions to a single authenticated domain.',
    justification: 'Used strictly to verify session state on the user-configured domain so the extension can sync authorized data without prompting for repeated sign-in.'
  },
  history: {
    riskLevel: 'HIGH',
    alternative: 'Remove history permission unless core product functionality directly searches or organizes past visits.',
    justification: 'Used solely when the user explicitly triggers history search inside the extension popup; history entries are processed locally and never leave the device.'
  },
  management: {
    riskLevel: 'HIGH',
    alternative: 'Remove management permission unless the extension explicitly acts as an extension manager.',
    justification: 'Required to list and toggle installed extensions solely upon direct user action within the extension management view.'
  },
  clipboardRead: {
    riskLevel: 'HIGH',
    alternative: 'Use user-initiated paste events in an input field instead of background clipboardRead.',
    justification: 'Reads clipboard text only when the user clicks the paste-import button to capture a snippet; never polls the clipboard in the background.'
  },
  nativeMessaging: {
    riskLevel: 'HIGH',
    alternative: 'Use browser-native Web APIs or local file import/export if a companion binary is not strictly required.',
    justification: 'Communicates exclusively with the user-installed local companion binary to perform local-only tasks initiated by the user.'
  },
  tabs: {
    riskLevel: 'MEDIUM',
    alternative: 'Replace with activeTab if the extension only needs the current tab URL/title after a user click.',
    justification: 'Used to read the active tab URL and title across open windows when the user triggers tab organization; tab metadata is never transmitted externally.'
  },
  webRequest: {
    riskLevel: 'MEDIUM',
    alternative: 'Prefer declarativeNetRequest for rule-based request filtering or header modification in MV3.',
    justification: 'Observes network request metadata strictly on user-selected domains to diagnose page load issues locally.'
  },
  scripting: {
    riskLevel: 'MEDIUM',
    alternative: 'Pair scripting with activeTab instead of broad host_permissions so injection occurs only on user invocation.',
    justification: 'Injects the extension content script on demand only after the user clicks the toolbar action on the current page.'
  },
  activeTab: {
    riskLevel: 'LOW',
    alternative: 'Already follows least-privilege for user-invoked single-tab actions.',
    justification: 'Grants temporary access to the active tab only when the user explicitly clicks the extension icon or keyboard shortcut.'
  },
  storage: {
    riskLevel: 'LOW',
    alternative: 'Already follows least-privilege for local extension settings.',
    justification: 'Stores user preferences and local extension state via chrome.storage without external server storage.'
  },
  alarms: {
    riskLevel: 'LOW',
    alternative: 'Already follows MV3 service worker scheduling best practice.',
    justification: 'Schedules periodic background maintenance tasks in the MV3 service worker without keeping a persistent background page open.'
  },
  contextMenus: {
    riskLevel: 'LOW',
    alternative: 'Already follows least-privilege for right-click menu actions.',
    justification: 'Adds a context menu item so the user can explicitly invoke the extension on selected text or links.'
  },
  notifications: {
    riskLevel: 'LOW',
    alternative: 'Already follows least-privilege for user-facing status alerts.',
    justification: 'Displays brief completion or error notifications directly triggered by user-initiated extension tasks.'
  }
};

const CONTROL_CHAR_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const HTML_TAG_RE = /<\s*\/?\s*[a-z][^>]*>/i;
const JS_URI_RE = /\b(?:javascript|vbscript)\s*:|data\s*:\s*text\/html/i;
const PROMPT_INJECTION_RE = /\b(?:ignore\s+previous\s+instructions|system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode)\b/i;

export function sanitizeMetadataString(value) {
  if (typeof value !== 'string') {
    return { cleaned: '', suspicious: false, reasons: [] };
  }
  const reasons = [];
  if (CONTROL_CHAR_RE.test(value)) {
    reasons.push('control_chars');
  }
  CONTROL_CHAR_RE.lastIndex = 0;

  if (HTML_TAG_RE.test(value)) {
    reasons.push('html_tag');
  }
  if (JS_URI_RE.test(value)) {
    reasons.push('script_uri');
  }
  if (PROMPT_INJECTION_RE.test(value)) {
    reasons.push('instruction_like_string');
  }

  const cleaned = value.replace(CONTROL_CHAR_RE, ' ').trim();
  return {
    cleaned,
    suspicious: reasons.length > 0,
    reasons
  };
}

function isHostPattern(str) {
  if (typeof str !== 'string') return false;
  return (
    str === '<all_urls>' ||
    /^(?:https?|ftp|file|\*):\/\/.+/.test(str.trim())
  );
}

function isOverbroadHostPattern(pattern) {
  const trimmed = String(pattern || '').trim().toLowerCase();
  if (trimmed === '<all_urls>') return true;
  if (/^(?:https?|\*):\/\/\*(?:\/\*|\/)?$/.test(trimmed)) return true;
  if (/^(?:https?|\*):\/\/\*\.(?:com|org|net|io)(?:\/\*|\/)?$/.test(trimmed)) return true;
  return false;
}

function isPlainObject(val) {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}

function normalizeStringArray(arr) {
  if (!Array.isArray(arr)) return [];
  return arr.filter((item) => typeof item === 'string' && item.trim().length > 0);
}

export function auditChromeManifest({ jsonText } = {}) {
  const raw = typeof jsonText === 'string' ? jsonText : '';
  if (raw.trim().length === 0) {
    return {
      status: 'EMPTY',
      ok: false,
      errorCode: null,
      errorMessage: '',
      manifestSummary: null,
      suspiciousMetadataCount: 0,
      findings: [],
      permissionItems: []
    };
  }

  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    return {
      status: 'INVALID_MANIFEST_JSON',
      ok: false,
      errorCode: 'INVALID_MANIFEST_JSON',
      errorMessage: `Invalid JSON syntax: ${err instanceof Error ? err.message : 'Unable to parse JSON'}. Paste a valid Chrome manifest.json object.`,
      manifestSummary: null,
      suspiciousMetadataCount: 0,
      findings: [],
      permissionItems: []
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      status: 'INVALID_MANIFEST_JSON',
      ok: false,
      errorCode: 'INVALID_MANIFEST_JSON',
      errorMessage: 'Manifest root must be a JSON object ({ ... }).',
      manifestSummary: null,
      suspiciousMetadataCount: 0,
      findings: [],
      permissionItems: []
    };
  }

  const hasName = typeof parsed.name === 'string' && parsed.name.trim().length > 0;
  const hasVersion = typeof parsed.version === 'string' && parsed.version.trim().length > 0;
  const hasManifestVersion =
    parsed.manifest_version !== undefined &&
    parsed.manifest_version !== null &&
    parsed.manifest_version !== '' &&
    typeof parsed.manifest_version === 'number' &&
    Number.isFinite(parsed.manifest_version);

  if (!hasName && !hasVersion && !hasManifestVersion) {
    return {
      status: 'INVALID_MANIFEST_JSON',
      ok: false,
      errorCode: 'INVALID_MANIFEST_JSON',
      errorMessage: 'Missing required Chrome manifest keys (name, version, manifest_version). No dummy values were fabricated.',
      manifestSummary: null,
      suspiciousMetadataCount: 0,
      findings: [],
      permissionItems: []
    };
  }

  const findings = [];
  const permissionItems = [];
  const seenPermissionKeys = new Set();
  let suspiciousMetadataCount = 0;

  const metadataFields = ['name', 'short_name', 'description', 'author', 'homepage_url'];
  const sanitizedSummary = {
    name: hasName ? sanitizeMetadataString(parsed.name).cleaned : '(missing name)',
    version: hasVersion ? sanitizeMetadataString(parsed.version).cleaned : '(missing version)',
    manifestVersion: hasManifestVersion ? parsed.manifest_version : null
  };

  for (const field of metadataFields) {
    if (typeof parsed[field] === 'string') {
      const check = sanitizeMetadataString(parsed[field]);
      if (check.suspicious) {
        suspiciousMetadataCount += 1;
        findings.push({
          key_or_permission: field,
          category: 'SUSPICIOUS_METADATA_STRING',
          risk_level: 'HIGH',
          least_privilege_alternative: `Strip control characters, HTML tags, script URIs, or directive text from manifest "${field}".`,
          justification_draft: `Sanitize "${field}" before Chrome Web Store upload (detected: ${check.reasons.join(', ')}).`,
          suspicious_metadata: true
        });
      }
    }
  }

  if (!hasManifestVersion) {
    findings.push({
      key_or_permission: 'manifest_version',
      category: 'MV3_MIGRATION',
      risk_level: 'CRITICAL',
      least_privilege_alternative: 'Set "manifest_version": 3 explicitly (Chrome Web Store requires MV3).',
      justification_draft: 'Required structural key for Chrome Web Store MV3 submission.',
      suspicious_metadata: false
    });
  } else if (parsed.manifest_version !== 3) {
    findings.push({
      key_or_permission: `manifest_version: ${parsed.manifest_version}`,
      category: 'MV3_MIGRATION',
      risk_level: 'CRITICAL',
      least_privilege_alternative: 'Migrate to "manifest_version": 3. New MV2 submissions are rejected on Chrome Web Store.',
      justification_draft: 'Upgrade manifest_version to 3 and migrate background/action/CSP keys to MV3 schema.',
      suspicious_metadata: false
    });
  }

  if (Object.prototype.hasOwnProperty.call(parsed, 'browser_action')) {
    findings.push({
      key_or_permission: 'browser_action',
      category: 'MV3_MIGRATION',
      risk_level: 'HIGH',
      least_privilege_alternative: 'Replace "browser_action" with the unified MV3 "action" key.',
      justification_draft: 'Rename browser_action to action per Chrome Extensions Manifest V3 specification.',
      suspicious_metadata: false
    });
  }

  if (Object.prototype.hasOwnProperty.call(parsed, 'page_action')) {
    findings.push({
      key_or_permission: 'page_action',
      category: 'MV3_MIGRATION',
      risk_level: 'HIGH',
      least_privilege_alternative: 'Replace "page_action" with "action" and declarativeContent rules.',
      justification_draft: 'Rename page_action to action per Chrome Extensions Manifest V3 specification.',
      suspicious_metadata: false
    });
  }

  if (isPlainObject(parsed.background)) {
    if (Array.isArray(parsed.background.scripts) || typeof parsed.background.page === 'string') {
      findings.push({
        key_or_permission: Array.isArray(parsed.background.scripts) ? 'background.scripts' : 'background.page',
        category: 'MV3_MIGRATION',
        risk_level: 'HIGH',
        least_privilege_alternative: 'Migrate to "background": { "service_worker": "sw.js" }.',
        justification_draft: 'Convert persistent background scripts/page into an event-driven MV3 service worker.',
        suspicious_metadata: false
      });
    }
    if (parsed.background.persistent === true) {
      findings.push({
        key_or_permission: 'background.persistent',
        category: 'MV3_MIGRATION',
        risk_level: 'MEDIUM',
        least_privilege_alternative: 'Remove "background.persistent" when migrating to MV3 service_worker.',
        justification_draft: 'MV3 service workers are non-persistent by design; persist state in chrome.storage.',
        suspicious_metadata: false
      });
    }
  }

  if (typeof parsed.content_security_policy === 'string') {
    findings.push({
      key_or_permission: 'content_security_policy',
      category: 'MV3_MIGRATION',
      risk_level: 'HIGH',
      least_privilege_alternative: 'Use MV3 object format: { "extension_pages": "script-src \'self\'; object-src \'self\'" }.',
      justification_draft: 'Convert string content_security_policy into MV3 object format and avoid remote code execution.',
      suspicious_metadata: false
    });
  }

  const permissionsList = normalizeStringArray(parsed.permissions);
  const hostPermissionsList = normalizeStringArray(parsed.host_permissions);
  const optionalPermissionsList = normalizeStringArray(parsed.optional_permissions);
  const optionalHostPermissionsList = normalizeStringArray(parsed.optional_host_permissions);

  const registerPermissionItem = (item) => {
    findings.push(item);
    if (!seenPermissionKeys.has(item.key_or_permission)) {
      seenPermissionKeys.add(item.key_or_permission);
      permissionItems.push(item);
    }
  };

  for (const perm of permissionsList) {
    const check = sanitizeMetadataString(perm);
    if (check.suspicious) {
      suspiciousMetadataCount += 1;
    }
    const cleanPerm = check.cleaned || perm;

    if (cleanPerm === 'webRequestBlocking') {
      registerPermissionItem({
        key_or_permission: 'webRequestBlocking',
        category: 'MV3_MIGRATION',
        risk_level: 'CRITICAL',
        least_privilege_alternative: 'Migrate blocking rules to declarativeNetRequest or declarativeNetRequestWithHostAccess.',
        justification_draft: 'webRequestBlocking is restricted to enterprise policy-installed MV3 extensions; migrate to declarativeNetRequest for public Chrome Web Store listings.',
        suspicious_metadata: check.suspicious
      });
      continue;
    }

    if (isHostPattern(cleanPerm)) {
      const overbroad = isOverbroadHostPattern(cleanPerm);
      registerPermissionItem({
        key_or_permission: cleanPerm,
        category: 'HOST_PERMISSION',
        risk_level: overbroad ? 'HIGH' : 'MEDIUM',
        least_privilege_alternative: overbroad
          ? 'Move out of permissions into optional_host_permissions or replace with activeTab + specific origin domains.'
          : 'Move host match pattern from permissions into MV3 host_permissions (or optional_host_permissions).',
        justification_draft: overbroad
          ? `Host pattern "${cleanPerm}" grants access to all sites and triggers manual review. Narrow to specific target origins or request at runtime via optional_host_permissions.`
          : `Host access to "${cleanPerm}" is required solely for the extension's core feature on that origin; move to host_permissions in MV3.`,
        suspicious_metadata: check.suspicious
      });
      continue;
    }

    const rule = SENSITIVE_PERMISSION_RULES[cleanPerm];
    if (rule) {
      registerPermissionItem({
        key_or_permission: cleanPerm,
        category: rule.riskLevel === 'LOW' ? 'STANDARD_PERMISSION' : 'SENSITIVE_PERMISSION',
        risk_level: rule.riskLevel,
        least_privilege_alternative: rule.alternative,
        justification_draft: rule.justification,
        suspicious_metadata: check.suspicious
      });
    } else {
      registerPermissionItem({
        key_or_permission: cleanPerm,
        category: 'STANDARD_PERMISSION',
        risk_level: check.suspicious ? 'HIGH' : 'LOW',
        least_privilege_alternative: 'Confirm this permission is actively called in production code; remove if unused.',
        justification_draft: `Used strictly to support the extension's single core purpose via the Chrome "${cleanPerm}" API.`,
        suspicious_metadata: check.suspicious
      });
    }
  }

  for (const host of hostPermissionsList) {
    const check = sanitizeMetadataString(host);
    if (check.suspicious) {
      suspiciousMetadataCount += 1;
    }
    const cleanHost = check.cleaned || host;
    const overbroad = isOverbroadHostPattern(cleanHost);
    registerPermissionItem({
      key_or_permission: cleanHost,
      category: 'HOST_PERMISSION',
      risk_level: overbroad ? 'HIGH' : 'LOW',
      least_privilege_alternative: overbroad
        ? 'Narrow to exact required origins, use optional_host_permissions, or switch to activeTab.'
        : 'Already scoped to a specific origin; consider optional_host_permissions if only needed on user opt-in.',
      justification_draft: overbroad
        ? `Broad host permission "${cleanHost}" requires strong justification in CWS Privacy tab. Explain why the extension cannot restrict to specific domains or activeTab.`
        : `Grants access exclusively to "${cleanHost}" to perform the user-requested action on that site without reading unrelated tabs.`,
      suspicious_metadata: check.suspicious
    });
  }

  for (const optPerm of [...optionalPermissionsList, ...optionalHostPermissionsList]) {
    const check = sanitizeMetadataString(optPerm);
    if (check.suspicious) {
      suspiciousMetadataCount += 1;
      findings.push({
        key_or_permission: check.cleaned || optPerm,
        category: 'SUSPICIOUS_METADATA_STRING',
        risk_level: 'HIGH',
        least_privilege_alternative: 'Remove control characters or HTML/script payloads from optional permission entries.',
        justification_draft: `Sanitize optional permission entry (detected: ${check.reasons.join(', ')}).`,
        suspicious_metadata: true
      });
    }
  }

  if (Array.isArray(parsed.content_scripts)) {
    for (let i = 0; i < parsed.content_scripts.length; i += 1) {
      const cs = parsed.content_scripts[i];
      if (!isPlainObject(cs)) continue;
      const matches = normalizeStringArray(cs.matches);
      for (const matchPattern of matches) {
        const check = sanitizeMetadataString(matchPattern);
        if (check.suspicious) {
          suspiciousMetadataCount += 1;
        }
        const cleanPattern = check.cleaned || matchPattern;
        if (isOverbroadHostPattern(cleanPattern)) {
          registerPermissionItem({
            key_or_permission: `content_scripts[${i}].matches: ${cleanPattern}`,
            category: 'HOST_PERMISSION',
            risk_level: 'HIGH',
            least_privilege_alternative: 'Restrict content_scripts.matches to specific domains or inject on demand via chrome.scripting + activeTab.',
            justification_draft: `Static content script injection on "${cleanPattern}" runs on all matching pages and increases review scrutiny; narrow match patterns or use on-demand scripting.`,
            suspicious_metadata: check.suspicious
          });
        }
      }
    }
  }

  findings.sort((a, b) => (RISK_ORDER[a.risk_level] ?? 9) - (RISK_ORDER[b.risk_level] ?? 9));
  permissionItems.sort((a, b) => (RISK_ORDER[a.risk_level] ?? 9) - (RISK_ORDER[b.risk_level] ?? 9));

  return {
    status: 'AUDITED',
    ok: true,
    errorCode: null,
    errorMessage: '',
    manifestSummary: sanitizedSummary,
    suspiciousMetadataCount,
    findings,
    permissionItems
  };
}

export function buildJustificationPreview(auditResult, { limit = 5 } = {}) {
  const safeLimit = Number.isInteger(limit) && limit > 0 ? limit : 5;
  if (!auditResult || !auditResult.ok || !Array.isArray(auditResult.permissionItems)) {
    return {
      totalCount: 0,
      shownCount: 0,
      remainingCount: 0,
      items: [],
      previewText: ''
    };
  }

  const allItems = auditResult.permissionItems;
  const shownItems = allItems.slice(0, safeLimit);
  const remainingCount = Math.max(0, allItems.length - shownItems.length);

  if (shownItems.length === 0) {
    return {
      totalCount: 0,
      shownCount: 0,
      remainingCount: 0,
      items: [],
      previewText: ''
    };
  }

  const lines = [
    '# Chrome Web Store Privacy Tab — Permission Justification Draft (Top 5 Preview)',
    `Extension: ${auditResult.manifestSummary?.name || '(unknown)'} v${auditResult.manifestSummary?.version || '(unknown)'}`,
    `Showing ${shownItems.length} of ${allItems.length} permission/host entries (${remainingCount} remaining).`,
    ''
  ];

  shownItems.forEach((item, idx) => {
    lines.push(`${idx + 1}. [${item.risk_level}] ${item.key_or_permission}`);
    lines.push(`   CWS Justification Draft: ${item.justification_draft}`);
    lines.push(`   Least-Privilege Option: ${item.least_privilege_alternative}`);
    lines.push('');
  });

  if (remainingCount > 0) {
    lines.push(
      `--- ${remainingCount} additional permission(s) omitted in free 5-item preview. Export CSV/TSV below or use full submission pack for complete policy templates. ---`
    );
  }

  return {
    totalCount: allItems.length,
    shownCount: shownItems.length,
    remainingCount,
    items: shownItems,
    previewText: lines.join('\n').trim()
  };
}

function csvEscape(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  if (/[",\r\n]/.test(str)) {
    return `"${str.replace(/"/g, '""')}"`;
  }
  return str;
}

function tsvEscape(value) {
  let str = String(value ?? '').replace(/[\t\r\n]+/g, ' ');
  if (/^[=+\-@]/.test(str)) {
    str = `'${str}`;
  }
  return str;
}

export const EXPORT_COLUMNS = [
  'key_or_permission',
  'category',
  'risk_level',
  'least_privilege_alternative',
  'justification_draft',
  'suspicious_metadata'
];

export function buildManifestAuditCsv(auditResult) {
  if (!auditResult || !auditResult.ok || !Array.isArray(auditResult.findings) || auditResult.findings.length === 0) {
    return '';
  }
  const header = EXPORT_COLUMNS.join(',');
  const rows = auditResult.findings.map((row) =>
    EXPORT_COLUMNS.map((col) => csvEscape(row[col])).join(',')
  );
  return [header, ...rows].join('\r\n');
}

export function buildManifestAuditTsv(auditResult) {
  if (!auditResult || !auditResult.ok || !Array.isArray(auditResult.findings) || auditResult.findings.length === 0) {
    return '';
  }
  const header = EXPORT_COLUMNS.join('\t');
  const rows = auditResult.findings.map((row) =>
    EXPORT_COLUMNS.map((col) => tsvEscape(row[col])).join('\t')
  );
  return [header, ...rows].join('\n');
}

export function loadPersistedState(storage) {
  const fallback = { clearedByUser: false };
  if (!storage || typeof storage.getItem !== 'function') {
    return fallback;
  }
  try {
    const raw = storage.getItem(STORAGE_KEY);
    if (raw === null || raw === undefined || raw === '') {
      return fallback;
    }
    const parsed = JSON.parse(raw);
    if (isPlainObject(parsed) && typeof parsed.clearedByUser === 'boolean') {
      return { clearedByUser: parsed.clearedByUser };
    }
    return fallback;
  } catch {
    return fallback;
  }
}

export function savePersistedState(storage, state) {
  if (!storage || typeof storage.setItem !== 'function') {
    return false;
  }
  try {
    const safeState = {
      clearedByUser: Boolean(state && state.clearedByUser)
    };
    storage.setItem(STORAGE_KEY, JSON.stringify(safeState));
    return true;
  } catch {
    return false;
  }
}
