/**
 * Pure audit engine for OpenAPI 3.x (openapi.json) auth-gap detection,
 * V1 vs V2 breaking-change diff, PR BREAKING_CHANGES_DRAFT.md preview, and CSV/TSV export.
 * Zero external dependencies. Runs 100% locally.
 */
export const STORAGE_KEY = 'openapi_auditor_state_v1';
export const YAML_CONVERT_HINT =
  'Convert YAML to JSON in 1 line: npx -y js-yaml openapi.yaml > openapi.json (or: yq -o=json openapi.yaml > openapi.json)';
export const SEVERITY_ORDER = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3
};
export const EXPORT_COLUMNS = [
  'endpoint',
  'rule_code',
  'category',
  'severity',
  'summary',
  'remediation',
  'suspicious_metadata'
];
const HTTP_METHODS = ['get', 'post', 'put', 'patch', 'delete', 'options', 'head', 'trace'];
export const SAMPLE_BASE_V1_JSON = JSON.stringify(
  {
    openapi: '3.0.3',
    info: { title: 'Billing API', version: '1.0.0' },
    servers: [{ url: 'https://api.example.com/v1' }],
    security: [{ bearerAuth: [] }],
    components: {
      securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' }
      }
    },
    paths: {
      '/invoices': {
      get: {
        summary: 'List invoices',
        parameters: [{ name: 'limit', in: 'query', required: false, schema: { type: 'integer' } }],
        responses: { '200': { description: 'OK' } }
      }
      },
      '/invoices/{id}': {
      delete: {
        summary: 'Delete invoice',
        responses: { '204': { description: 'Deleted' } }
      }
      }
    }
  },
 null, 2
);
export const SAMPLE_CURRENT_V2_JSON = JSON.stringify(
  {
    openapi: '3.0.3',
    info: { title: 'Billing API', version: '2.0.0' },
    servers: [{ url: 'http://api.example.com/v2' }],
    security: [{ bearerAuth: [] }],
    components: {
      securitySchemes: {
      bearerAuth: { type: 'http', scheme: 'bearer', bearerFormat: 'JWT' },
      legacyKey: { type: 'apiKey', in: 'query', name: 'api_key' }
      }
    },
    paths: {
      '/invoices': {
      get: {
        summary: 'List invoices',
        security: [],
        parameters: [
          { name: 'limit', in: 'query', required: true, schema: { type: 'string' } },
          { name: 'tenant_id', in: 'header', required: true, schema: { type: 'string' } }
        ],
        responses: { '200': { description: 'OK' } }
      },
      post: {
        summary: 'Create invoice',
        security: [{ legacyKey: [] }],
        requestBody: {
          required: true,
          content: {
            'application/json': {
              schema: { type: 'object', required: ['amount', 'currency'] }
            }
          }
        },
        responses: { '201': { description: 'Created' } }
      }
      }
    }
  },
 null, 2
);
const CONTROL_CHAR_RE = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g;
const HTML_TAG_RE = /<\s*\/?\s*[a-z][^>]*>/i;
const JS_URI_RE = /\b(?:javascript|vbscript)\s*:|data\s*:\s*text\/html/i;
const PROMPT_INJECTION_RE = /\b(?:ignore\s+previous\s+instructions|system\s+prompt|you\s+are\s+now\s+in\s+developer\s+mode)\b/i;
function isPlainObject(val) {
  return typeof val === 'object' && val !== null && !Array.isArray(val);
}
export function sanitizeMetadataString(value) {
  if (typeof value !== 'string') {
    return { cleaned: '', suspicious: false, reasons: [] };
  }
  const reasons = [];
  if (CONTROL_CHAR_RE.test(value)) reasons.push('control_chars');
  CONTROL_CHAR_RE.lastIndex = 0;
  if (HTML_TAG_RE.test(value)) reasons.push('html_tag');
  if (JS_URI_RE.test(value)) reasons.push('script_uri');
  if (PROMPT_INJECTION_RE.test(value)) reasons.push('instruction_like_string');
  return {
    cleaned: value.replace(CONTROL_CHAR_RE, ' ').trim(),
    suspicious: reasons.length > 0,
    reasons
  };
}
export function looksLikeYaml(text) {
  if (typeof text !== 'string') return false;
  const trimmed = text.trim();
  if (!trimmed || trimmed.startsWith('{') || trimmed.startsWith('[')) return false;
  return /^(?:---\s*\n)?\s*(?:openapi|swagger|info|paths|components)\s*:/m.test(trimmed);
}
function parseOpenApiInput(rawText, label) {
  const text = typeof rawText === 'string' ? rawText : '';
  if (text.trim().length === 0) {
    return { status: 'EMPTY', spec: null, errorCode: null, errorMessage: '' };
  }
  if (looksLikeYaml(text)) {
    return {
      status: 'UNSUPPORTED_YAML_FORMAT',
      spec: null,
      errorCode: 'UNSUPPORTED_YAML_FORMAT',
      errorMessage: `${label} appears to be YAML, not JSON. ${YAML_CONVERT_HINT}`
    };
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    return {
      status: 'INVALID_OPENAPI_JSON',
      spec: null,
      errorCode: 'INVALID_OPENAPI_JSON',
      errorMessage: `${label} invalid JSON: ${err instanceof Error ? err.message : 'parse error'}.`
    };
  }
  if (!isPlainObject(parsed)) {
    return {
      status: 'INVALID_OPENAPI_JSON',
      spec: null,
      errorCode: 'INVALID_OPENAPI_JSON',
      errorMessage: `${label} root must be a JSON object ({ ... }).`
    };
  }
  const hasVersionKey =
    (typeof parsed.openapi === 'string' && parsed.openapi.trim().length > 0) ||
    (typeof parsed.swagger === 'string' && parsed.swagger.trim().length > 0);
  const hasPaths = isPlainObject(parsed.paths);
  if (!hasVersionKey && !hasPaths) {
    return {
      status: 'INVALID_OPENAPI_JSON',
      spec: null,
      errorCode: 'INVALID_OPENAPI_JSON',
      errorMessage: `${label} is missing required OpenAPI keys ("openapi"/"swagger" and "paths"). No dummy endpoints were fabricated.`
    };
  }
  return { status: 'OK', spec: parsed, errorCode: null, errorMessage: '' };
}
function getEffectiveSecurity(spec, op) {
  const topLevel = Array.isArray(spec.security) ? spec.security : null;
  const hasOpSecurity = Object.prototype.hasOwnProperty.call(op, 'security') && Array.isArray(op.security);
  if (hasOpSecurity) {
    return { source: 'operation', list: op.security, topLevel };
  }
  if (topLevel !== null) {
    return { source: 'top_level', list: topLevel, topLevel };
  }
  return { source: 'none', list: null, topLevel: null };
}
function extractOperations(spec) {
  const ops = new Map();
  if (!isPlainObject(spec.paths)) return ops;
  for (const [pathKey, pathItem] of Object.entries(spec.paths)) {
    if (!isPlainObject(pathItem)) continue;
    const sharedParams = Array.isArray(pathItem.parameters) ? pathItem.parameters : [];
    for (const method of HTTP_METHODS) {
      const op = pathItem[method];
      if (!isPlainObject(op)) continue;
      const endpoint = `${method.toUpperCase()} ${pathKey}`;
      const opParams = Array.isArray(op.parameters) ? op.parameters : [];
      const mergedParams = new Map();
      for (const p of [...sharedParams, ...opParams]) {
      if (isPlainObject(p) && typeof p.name === 'string' && typeof p.in === 'string') {
        mergedParams.set(`${p.in}:${p.name}`, p);
      }
      }
      ops.set(endpoint, { endpoint, pathKey, method: method.toUpperCase(), op, params: mergedParams });
    }
  }
  return ops;
}
function getJsonBodyRequiredFields(op) {
  if (!isPlainObject(op.requestBody) || !isPlainObject(op.requestBody.content)) return [];
  const jsonMedia =
    op.requestBody.content['application/json'] ||
    op.requestBody.content['application/*+json'];
  if (!isPlainObject(jsonMedia) || !isPlainObject(jsonMedia.schema)) return [];
  return Array.isArray(jsonMedia.schema.required)
    ? jsonMedia.schema.required.filter((x) => typeof x === 'string')
    : [];
}
function get2xxCodes(op) {
  if (!isPlainObject(op.responses)) return [];
  return Object.keys(op.responses).filter((code) => /^2\d\d$/.test(code));
}
export function auditOpenApiSpecs({ currentJsonText = '', baseJsonText = '' } = {}) {
  const currentParsed = parseOpenApiInput(currentJsonText, 'Current (V2) spec');
  if (currentParsed.status === 'EMPTY') {
    return {
      status: 'EMPTY',
      ok: false,
      errorCode: null,
      errorMessage: '',
      yamlHint: '',
      specSummary: null,
      suspiciousMetadataCount: 0,
      findings: []
    };
  }
  if (currentParsed.status !== 'OK') {
    return {
      status: currentParsed.status,
      ok: false,
      errorCode: currentParsed.errorCode,
      errorMessage: currentParsed.errorMessage,
      yamlHint: currentParsed.status === 'UNSUPPORTED_YAML_FORMAT' ? YAML_CONVERT_HINT : '',
      specSummary: null,
      suspiciousMetadataCount: 0,
      findings: []
    };
  }
  let baseSpec = null;
  if (typeof baseJsonText === 'string' && baseJsonText.trim().length > 0) {
    const baseParsed = parseOpenApiInput(baseJsonText, 'Base (V1) spec');
    if (baseParsed.status !== 'OK') {
      return {
      status: baseParsed.status,
      ok: false,
      errorCode: baseParsed.errorCode,
      errorMessage: baseParsed.errorMessage,
      yamlHint: baseParsed.status === 'UNSUPPORTED_YAML_FORMAT' ? YAML_CONVERT_HINT : '',
      specSummary: null,
      suspiciousMetadataCount: 0,
      findings: []
      };
    }
    baseSpec = baseParsed.spec;
  }
  const spec = currentParsed.spec;
  const findings = [];
  let suspiciousMetadataCount = 0;
  const inspectMeta = (endpoint, fieldName, value) => {
    if (typeof value !== 'string') return;
    const res = sanitizeMetadataString(value);
    if (res.suspicious) {
      suspiciousMetadataCount += 1;
      findings.push({
      endpoint,
      rule_code: 'SUSPICIOUS_METADATA_STRING',
      category: 'ZERO_TRUST',
      severity: 'HIGH',
      summary: `Suspicious string in ${fieldName} (${res.reasons.join(', ')}).`,
      remediation: `Strip control characters, HTML tags, script URIs, or directive text from ${fieldName}.`,
      suspicious_metadata: true
      });
    }
  };
  const infoObj = isPlainObject(spec.info) ? spec.info : {};
  inspectMeta('GLOBAL', 'info.title', infoObj.title);
  inspectMeta('GLOBAL', 'info.description', infoObj.description);
  if (Array.isArray(spec.servers)) {
    for (const srv of spec.servers) {
      if (!isPlainObject(srv) || typeof srv.url !== 'string') continue;
      inspectMeta('GLOBAL', 'servers.url', srv.url);
      if (/^http:\/\/(?!localhost\b|127\.0\.0\.1\b)/i.test(srv.url.trim())) {
      findings.push({
        endpoint: 'GLOBAL',
        rule_code: 'INSECURE_SERVER_URL',
        category: 'AUTH_GAP',
        severity: 'MEDIUM',
        summary: `Non-HTTPS server URL declared: ${sanitizeMetadataString(srv.url).cleaned}`,
        remediation: 'Switch production servers[].url to https:// to prevent credential interception.',
        suspicious_metadata: false
      });
      }
    }
  }
  const schemes =
    isPlainObject(spec.components) && isPlainObject(spec.components.securitySchemes)
      ? spec.components.securitySchemes
      : {};
  const currentOps = extractOperations(spec);
  for (const { endpoint, pathKey, op, params } of currentOps.values()) {
    inspectMeta(endpoint, 'path', pathKey);
    inspectMeta(endpoint, 'summary', op.summary);
    inspectMeta(endpoint, 'description', op.description);
    for (const p of params.values()) {
      inspectMeta(endpoint, `param:${p.name}`, p.name);
    }
    const eff = getEffectiveSecurity(spec, op);
    if (eff.source === 'operation' && eff.list.length === 0) {
      findings.push({
      endpoint,
      rule_code: 'AUTH_OVERRIDE_EMPTY',
      category: 'AUTH_GAP',
      severity: 'CRITICAL',
      summary:
        eff.topLevel && eff.topLevel.length > 0
          ? 'Operation sets security: [] which overrides and disables top-level authentication.'
          : 'Operation explicitly sets security: [] (unauthenticated public endpoint).',
      remediation: 'Remove security: [] or declare an explicit security scheme unless intentionally public.',
      suspicious_metadata: false
      });
    } else if (eff.source === 'none' || (Array.isArray(eff.list) && eff.list.length === 0)) {
      findings.push({
      endpoint,
      rule_code: 'UNAUTHENTICATED_ENDPOINT',
      category: 'AUTH_GAP',
      severity: 'HIGH',
      summary: 'Endpoint has neither top-level nor operation-level security requirements.',
      remediation: 'Define components.securitySchemes and apply top-level or per-operation security.',
      suspicious_metadata: false
      });
    } else if (Array.isArray(eff.list)) {
      const allowsAnonymous = eff.list.some((req) => isPlainObject(req) && Object.keys(req).length === 0);
      if (allowsAnonymous) {
      findings.push({
        endpoint,
        rule_code: 'UNAUTHENTICATED_ENDPOINT',
        category: 'AUTH_GAP',
        severity: 'HIGH',
        summary: 'Security requirement list includes empty object {}, permitting anonymous access.',
        remediation: 'Remove {} from security array unless unauthenticated access is explicitly required.',
        suspicious_metadata: false
      });
      }
      for (const req of eff.list) {
      if (!isPlainObject(req)) continue;
      for (const schemeName of Object.keys(req)) {
        const schemeDef = schemes[schemeName];
        if (!isPlainObject(schemeDef)) {
          findings.push({
            endpoint,
            rule_code: 'WEAK_OR_UNDEFINED_SCHEME',
            category: 'AUTH_GAP',
            severity: 'HIGH',
            summary: `References undefined security scheme "${schemeName}".`,
            remediation: `Define "${schemeName}" under components.securitySchemes.`,
            suspicious_metadata: false
          });
        } else if (schemeDef.type === 'apiKey' && schemeDef.in === 'query') {
          findings.push({
            endpoint,
            rule_code: 'WEAK_OR_UNDEFINED_SCHEME',
            category: 'AUTH_GAP',
            severity: 'HIGH',
            summary: `Security scheme "${schemeName}" passes API key in query string (leaks to logs/referrers).`,
            remediation: 'Move API key to HTTP Authorization header or custom header (in: "header").',
            suspicious_metadata: false
          });
        } else if (schemeDef.type === 'http' && String(schemeDef.scheme || '').toLowerCase() === 'basic') {
          findings.push({
            endpoint,
            rule_code: 'WEAK_OR_UNDEFINED_SCHEME',
            category: 'AUTH_GAP',
            severity: 'MEDIUM',
            summary: `Security scheme "${schemeName}" uses HTTP Basic authentication.`,
            remediation: 'Prefer short-lived Bearer JWT or OAuth2 tokens over static Basic credentials.',
            suspicious_metadata: false
          });
        }
      }
      }
    }
  }
  if (baseSpec) {
    const baseOps = extractOperations(baseSpec);
    for (const [endpoint, baseEntry] of baseOps.entries()) {
      const currEntry = currentOps.get(endpoint);
      if (!currEntry) {
      findings.push({
        endpoint,
        rule_code: 'ENDPOINT_REMOVED',
        category: 'BREAKING_DIFF',
        severity: 'CRITICAL',
        summary: 'Operation existed in Base (V1) but was removed in Current (V2).',
        remediation: 'Restore the endpoint, mark deprecated: true first, or bump major API version.',
        suspicious_metadata: false
      });
      continue;
      }
      const baseSec = getEffectiveSecurity(baseSpec, baseEntry.op);
      const currSec = getEffectiveSecurity(spec, currEntry.op);
      const baseProtected =
      Array.isArray(baseSec.list) &&
      baseSec.list.length > 0 &&
      !baseSec.list.some((r) => isPlainObject(r) && Object.keys(r).length === 0);
      const currProtected =
      Array.isArray(currSec.list) &&
      currSec.list.length > 0 &&
      !currSec.list.some((r) => isPlainObject(r) && Object.keys(r).length === 0);
      if (baseProtected && !currProtected) {
      findings.push({
        endpoint,
        rule_code: 'SECURITY_DOWNGRADED',
        category: 'BREAKING_DIFF',
        severity: 'CRITICAL',
        summary: 'Endpoint was authenticated in V1 but became unauthenticated in V2.',
        remediation: 'Restore authentication requirement before merge or document intentional public exposure.',
        suspicious_metadata: false
      });
      }
      for (const [paramKey, currParam] of currEntry.params.entries()) {
      const baseParam = baseEntry.params.get(paramKey);
      if (!baseParam && currParam.required === true) {
        findings.push({
          endpoint,
          rule_code: 'REQUIRED_PARAM_ADDED',
          category: 'BREAKING_DIFF',
          severity: 'CRITICAL',
          summary: `New required ${currParam.in} parameter "${currParam.name}" added in V2.`,
          remediation: `Make "${currParam.name}" optional with a server-side default for backward compatibility.`,
          suspicious_metadata: false
        });
      } else if (baseParam) {
        if (baseParam.required !== true && currParam.required === true) {
          findings.push({
            endpoint,
            rule_code: 'REQUIRED_PARAM_ADDED',
            category: 'BREAKING_DIFF',
            severity: 'CRITICAL',
            summary: `Existing ${currParam.in} parameter "${currParam.name}" changed from optional to required.`,
            remediation: `Keep "${currParam.name}" optional in V2 or version the endpoint.`,
            suspicious_metadata: false
          });
        }
        const baseType = isPlainObject(baseParam.schema) ? baseParam.schema.type : undefined;
        const currType = isPlainObject(currParam.schema) ? currParam.schema.type : undefined;
        if (baseType && currType && baseType !== currType) {
          findings.push({
            endpoint,
            rule_code: 'PARAM_TYPE_CHANGED',
            category: 'BREAKING_DIFF',
            severity: 'HIGH',
            summary: `Parameter "${currParam.name}" schema type changed from "${baseType}" to "${currType}".`,
            remediation: `Preserve "${baseType}" input compatibility or introduce a new parameter name.`,
            suspicious_metadata: false
          });
        }
      }
      }
      const baseBodyReq = isPlainObject(baseEntry.op.requestBody) && baseEntry.op.requestBody.required === true;
      const currBodyReq = isPlainObject(currEntry.op.requestBody) && currEntry.op.requestBody.required === true;
      if (!baseBodyReq && currBodyReq) {
      findings.push({
        endpoint,
        rule_code: 'REQUEST_BODY_NOW_REQUIRED',
        category: 'BREAKING_DIFF',
        severity: 'HIGH',
        summary: 'requestBody changed from optional/absent in V1 to required: true in V2.',
        remediation: 'Keep requestBody optional or handle empty payloads with defaults.',
        suspicious_metadata: false
      });
      }
      const baseReqFields = new Set(getJsonBodyRequiredFields(baseEntry.op));
      for (const field of getJsonBodyRequiredFields(currEntry.op)) {
      if (!baseReqFields.has(field)) {
        findings.push({
          endpoint,
          rule_code: 'REQUIRED_FIELD_ADDED_IN_BODY',
          category: 'BREAKING_DIFF',
          severity: 'HIGH',
          summary: `New required JSON body property "${field}" added in V2.`,
          remediation: `Make "${field}" optional with a default value to avoid breaking V1 clients.`,
          suspicious_metadata: false
        });
      }
      }
      const curr2xx = new Set(get2xxCodes(currEntry.op));
      for (const code of get2xxCodes(baseEntry.op)) {
      if (!curr2xx.has(code)) {
        findings.push({
          endpoint,
          rule_code: 'RESPONSE_2XX_REMOVED',
          category: 'BREAKING_DIFF',
          severity: 'HIGH',
          summary: `Success response status ${code} present in V1 was removed in V2.`,
          remediation: `Restore ${code} response contract or document status code migration.`,
          suspicious_metadata: false
        });
      }
      }
    }
  }
  findings.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
  return {
    status: 'AUDITED',
    ok: true,
    errorCode: null,
    errorMessage: '',
    yamlHint: '',
    specSummary: {
      title: typeof infoObj.title === 'string' && infoObj.title.trim() ? sanitizeMetadataString(infoObj.title).cleaned : '(untitled)',
      version: typeof infoObj.version === 'string' && infoObj.version.trim() ? sanitizeMetadataString(infoObj.version).cleaned : '(unversioned)',
      openapiVersion: String(spec.openapi || spec.swagger || '(missing)'),
      operationCount: currentOps.size,
      diffMode: Boolean(baseSpec)
    },
    suspiciousMetadataCount,
    findings
  };
}
export function buildBreakingChangesDraft(auditResult, { limit = 5 } = {}) {
  const safeLimit = Number.isInteger(limit) && limit > 0 ? limit : 5;
  if (!auditResult || !auditResult.ok || !Array.isArray(auditResult.findings) || auditResult.findings.length === 0) {
    return { totalCount: 0, shownCount: 0, remainingCount: 0, items: [], markdown: '' };
  }
  const all = auditResult.findings;
  const shown = all.slice(0, safeLimit);
  const remaining = Math.max(0, all.length - shown.length);
  const s = auditResult.specSummary || {};
  const lines = [
    '# BREAKING_CHANGES_DRAFT.md (PR Summary — Top 5 Preview)',
    `- API: ${s.title || '(untitled)'} v${s.version || '(unversioned)'} (OpenAPI ${s.openapiVersion || '?'})`,
    `- Mode: ${s.diffMode ? 'V1 vs V2 Breaking Diff + Auth-Gap Audit' : 'Single-Spec Auth-Gap Audit'}`,
    `- Showing ${shown.length} of ${all.length} finding(s) (${remaining} remaining)`,
    ''
  ];
  shown.forEach((f, idx) => {
    lines.push(`${idx + 1}. **[${f.severity}] \`${f.rule_code}\`** on \`${f.endpoint}\``);
    lines.push(`   - Impact: ${f.summary}`);
    lines.push(`   - Fix: ${f.remediation}`);
  });
  if (remaining > 0) {
    lines.push('');
    lines.push(`> ${remaining} additional finding(s) omitted in free 5-item preview. Export CSV/TSV or run CI gate pack for full report.`);
  }
  return {
    totalCount: all.length,
    shownCount: shown.length,
    remainingCount: remaining,
    items: shown,
    markdown: lines.join('\n')
  };
}
function csvEscape(value) {
  let str = String(value ?? '');
  if (/^[=+\-@\t\r]/.test(str)) str = `'${str}`;
  if (/[",\r\n]/.test(str)) return `"${str.replace(/"/g, '""')}"`;
  return str;
}
function tsvEscape(value) {
  let str = String(value ?? '').replace(/[\t\r\n]+/g, ' ');
  if (/^[=+\-@]/.test(str)) str = `'${str}`;
  return str;
}
export function buildOpenApiAuditCsv(auditResult) {
  if (!auditResult || !auditResult.ok || !Array.isArray(auditResult.findings) || auditResult.findings.length === 0) {
    return '';
  }
  const header = EXPORT_COLUMNS.join(',');
  const rows = auditResult.findings.map((r) => EXPORT_COLUMNS.map((c) => csvEscape(r[c])).join(','));
  return [header, ...rows].join('\r\n');
}
export function buildOpenApiAuditTsv(auditResult) {
  if (!auditResult || !auditResult.ok || !Array.isArray(auditResult.findings) || auditResult.findings.length === 0) {
    return '';
  }
  const header = EXPORT_COLUMNS.join('\t');
  const rows = auditResult.findings.map((r) => EXPORT_COLUMNS.map((c) => tsvEscape(r[c])).join('\t'));
  return [header, ...rows].join('\n');
}
export function loadPersistedState(storage) {
  const fallback = { clearedByUser: false };
  if (!storage || typeof storage.getItem !== 'function') return fallback;
  try {
    const raw = storage.getItem(STORAGE_KEY);
    if (!raw) return fallback;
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
  if (!storage || typeof storage.setItem !== 'function') return false;
  try {
    storage.setItem(STORAGE_KEY, JSON.stringify({ clearedByUser: Boolean(state && state.clearedByUser) }));
    return true;
  } catch {
    return false;
  }
}
