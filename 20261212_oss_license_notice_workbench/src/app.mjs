import {
  SAMPLE_LOCKFILE_JSON,
  auditLockfileLicenses,
  buildNoticesPreview,
  buildAuditCsv,
  buildAuditTsv,
} from './engine.mjs';

export const STORAGE_KEY = 'oss_license_notice_workbench_v1';

/**
 * P-03 / P-04: Safe localStorage load with try/catch + strict schema validation.
 * Stores ONLY { includeDev, clearedByUser }. Never auto-reinjects sample lockfile.
 */
export function loadPersistedPrefs(storage) {
  const fallback = { includeDev: false, clearedByUser: false, recoveredFromCorrupt: false };
  if (!storage || typeof storage.getItem !== 'function') return fallback;
  try {
    const raw = storage.getItem(STORAGE_KEY);
    if (raw === null || raw === undefined || raw === '') return fallback;
    const parsed = JSON.parse(raw);
    if (
      !parsed ||
      typeof parsed !== 'object' ||
      Array.isArray(parsed) ||
      typeof parsed.includeDev !== 'boolean' ||
      typeof parsed.clearedByUser !== 'boolean'
    ) {
      return { includeDev: false, clearedByUser: false, recoveredFromCorrupt: true };
    }
    return {
      includeDev: parsed.includeDev,
      clearedByUser: parsed.clearedByUser,
      recoveredFromCorrupt: false,
    };
  } catch {
    return { includeDev: false, clearedByUser: false, recoveredFromCorrupt: true };
  }
}

export function savePersistedPrefs(storage, prefs) {
  if (!storage || typeof storage.setItem !== 'function') return false;
  try {
    storage.setItem(
      STORAGE_KEY,
      JSON.stringify({
        includeDev: Boolean(prefs?.includeDev),
        clearedByUser: Boolean(prefs?.clearedByUser),
      })
    );
    return true;
  } catch {
    return false;
  }
}

function clearChildren(node) {
  if (!node) return;
  if (typeof node.replaceChildren === 'function') {
    node.replaceChildren();
    return;
  }
  if (Array.isArray(node.children)) {
    node.children.length = 0;
  }
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function createTextElement(doc, tag, text, className = '') {
  const el = doc.createElement(tag);
  if (className) el.className = className;
  el.textContent = String(text ?? '');
  return el;
}

/**
 * Mount the workbench onto a DOM document + storage instance.
 * V2-F2 Zero-Trust DOM Rule: Uses textContent and createElement strictly (textContent-only DOM nodes).
 */
export function mountWorkbench({
  doc = typeof document !== 'undefined' ? document : null,
  storage = typeof localStorage !== 'undefined' ? localStorage : null,
  clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : null,
  downloadFn = null,
} = {}) {
  if (!doc) return null;

  const jsonInput = doc.getElementById('jsonInput');
  const fileInput = doc.getElementById('fileInput');
  const dropZone = doc.getElementById('dropZone');
  const includeDevToggle = doc.getElementById('includeDevToggle');
  const auditBtn = doc.getElementById('auditBtn');
  const loadSampleBtn = doc.getElementById('loadSampleBtn');
  const clearAllBtn = doc.getElementById('clearAllBtn');
  const downloadCsvBtn = doc.getElementById('downloadCsvBtn');
  const copyTsvBtn = doc.getElementById('copyTsvBtn');
  const statusMessage = doc.getElementById('statusMessage');
  const exportReason = doc.getElementById('exportReason');
  const errorBox = doc.getElementById('errorBox');
  const summaryLine = doc.getElementById('summaryLine');
  const resultTbody = doc.getElementById('resultTbody');
  const noticesSection = doc.getElementById('noticesSection');
  const noticesMeta = doc.getElementById('noticesMeta');
  const noticesPreview = doc.getElementById('noticesPreview');

  let prefs = loadPersistedPrefs(storage);
  let lastFileName = '';
  let currentAudit = {
    status: 'EMPTY_PACKAGES',
    detectedFormat: null,
    guidance: null,
    error: null,
    warning: null,
    packages: [],
    counts: {
      total: 0,
      STRONG_COPYLEFT: 0,
      WEAK_COPYLEFT: 0,
      NON_OSI_OR_CUSTOM: 0,
      PERMISSIVE_DUAL: 0,
      PERMISSIVE: 0,
      installScriptCount: 0,
      suspiciousMetadataCount: 0,
    },
  };

  includeDevToggle.checked = prefs.includeDev;

  const renderEmptyRow = () => {
    clearChildren(resultTbody);
    const tr = doc.createElement('tr');
    tr.className = 'empty-row';
    const td = createTextElement(
      doc,
      'td',
      'Drop or paste a lockfile JSON above to inspect license, install-script, and metadata risks.'
    );
    td.colSpan = 7;
    tr.appendChild(td);
    resultTbody.appendChild(tr);
  };

  const renderAudit = (audit, noticeText = '', showErrorBox = false) => {
    currentAudit = audit;
    const count = audit.packages.length;
    const hasPackages = count > 0;

    // P-02: Disable exports when valid packages === 0 with explicit reason
    downloadCsvBtn.disabled = !hasPackages;
    copyTsvBtn.disabled = !hasPackages;
    exportReason.textContent = hasPackages
      ? ''
      : 'Export disabled: 0 audited packages available. Drop or paste a valid package-lock.json first.';

    if (noticeText) {
      statusMessage.textContent = noticeText;
    }

    if (showErrorBox && audit.error) {
      errorBox.hidden = false;
      const parts = [`${audit.status}${audit.detectedFormat ? ` (${audit.detectedFormat})` : ''}: ${audit.error}`];
      if (audit.guidance) parts.push(`Guidance: ${audit.guidance}`);
      errorBox.textContent = parts.join(' ');
    } else if (audit.warning) {
      errorBox.hidden = false;
      errorBox.textContent = `Warning: ${audit.warning}`;
    } else {
      errorBox.hidden = true;
      errorBox.textContent = '';
    }

    if (!hasPackages) {
      summaryLine.textContent = '0 packages audited';
      renderEmptyRow();
      noticesSection.hidden = true;
      noticesMeta.textContent = '';
      noticesPreview.textContent = '';
      return;
    }

    const c = audit.counts;
    summaryLine.textContent =
      `Total ${c.total} | Strong Copyleft ${c.STRONG_COPYLEFT} | Non-OSI/Missing ${c.NON_OSI_OR_CUSTOM} | Weak Copyleft ${c.WEAK_COPYLEFT} | Install Scripts ${c.installScriptCount} | Suspicious Metadata ${c.suspiciousMetadataCount}`;

    clearChildren(resultTbody);
    audit.packages.forEach((p) => {
      const tr = doc.createElement('tr');

      const tdPkg = doc.createElement('td');
      tdPkg.appendChild(createTextElement(doc, 'strong', p.name));
      tdPkg.appendChild(createTextElement(doc, 'span', p.packagePath, 'pkg-path'));
      tr.appendChild(tdPkg);

      const tdVer = doc.createElement('td');
      tdVer.appendChild(createTextElement(doc, 'code', p.version));
      tr.appendChild(tdVer);

      tr.appendChild(createTextElement(doc, 'td', p.scope));

      const tdLic = doc.createElement('td');
      tdLic.appendChild(createTextElement(doc, 'code', p.licenseRaw));
      tr.appendChild(tdLic);

      const tdRisk = doc.createElement('td');
      const isHighRisk =
        p.riskCategory === 'STRONG_COPYLEFT' || p.riskCategory === 'NON_OSI_OR_CUSTOM';
      if (isHighRisk) {
        tdRisk.appendChild(createTextElement(doc, 'span', p.riskCategory, 'risk-flag'));
      } else {
        tdRisk.textContent = p.riskCategory;
      }
      tr.appendChild(tdRisk);

      const tdFlags = doc.createElement('td');
      if (p.flags.length === 0) {
        tdFlags.textContent = 'No';
      } else {
        p.flags.forEach((flag) => {
          tdFlags.appendChild(createTextElement(doc, 'span', flag, 'risk-flag'));
        });
      }
      tr.appendChild(tdFlags);

      tr.appendChild(createTextElement(doc, 'td', p.actionNote));
      resultTbody.appendChild(tr);
    });

    const preview = buildNoticesPreview(audit, { limit: 5 });
    const shownCount = Math.min(5, count);
    noticesSection.hidden = false;
    noticesMeta.textContent = `Showing ${shownCount} of ${count} packages`;
    noticesPreview.textContent = preview;
  };

  const runAudit = (rawText, { clearedByUser = false, notice = '', showErrorBox = true, fileName = '' } = {}) => {
    prefs = { includeDev: Boolean(includeDevToggle.checked), clearedByUser };
    savePersistedPrefs(storage, prefs);
    lastFileName = fileName || '';

    const text = String(rawText ?? '');
    if (text.trim() === '') {
      const emptyAudit = {
        status: 'EMPTY_PACKAGES',
        detectedFormat: null,
        guidance: null,
        error: null,
        warning: null,
        packages: [],
        counts: {
          total: 0,
          STRONG_COPYLEFT: 0,
          WEAK_COPYLEFT: 0,
          NON_OSI_OR_CUSTOM: 0,
          PERMISSIVE_DUAL: 0,
          PERMISSIVE: 0,
          installScriptCount: 0,
          suspiciousMetadataCount: 0,
        },
      };
      renderAudit(
        emptyAudit,
        notice || (clearedByUser ? 'Cleared (sample will not auto-reinject on reload).' : 'Awaiting lockfile JSON.'),
        false
      );
      return emptyAudit;
    }

    const audit = auditLockfileLicenses({
      jsonText: text,
      includeDev: prefs.includeDev,
      fileName: lastFileName,
    });
    const msg =
      audit.status === 'OK'
        ? notice || `Audit complete: ${audit.counts.total} package(s) inspected (${audit.sourceKind}).`
        : notice || `Audit halted (${audit.status}).`;
    renderAudit(audit, msg, showErrorBox && audit.status !== 'OK');
    return audit;
  };

  const handleLoadSample = () => {
    jsonInput.value = SAMPLE_LOCKFILE_JSON;
    return runAudit(SAMPLE_LOCKFILE_JSON, {
      clearedByUser: false,
      fileName: 'package-lock.json',
      notice: 'Sample package-lock.json loaded and audited.',
    });
  };

  const handleClearAll = () => {
    jsonInput.value = '';
    if (fileInput) fileInput.value = '';
    return runAudit('', {
      clearedByUser: true,
      fileName: '',
      notice: 'Input and audit results cleared (sample will not auto-reinject on reload).',
      showErrorBox: false,
    });
  };

  const handleDownloadCsv = () => {
    if (currentAudit.packages.length === 0) return false;
    const csv = buildAuditCsv(currentAudit);
    const filename = 'oss_license_audit_report.csv';
    if (typeof downloadFn === 'function') {
      downloadFn(filename, csv);
      statusMessage.textContent = `Exported ${filename}.`;
      return true;
    }
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = doc.createElement('a');
    a.href = url;
    a.download = filename;
    doc.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    statusMessage.textContent = `Downloaded ${filename}.`;
    return true;
  };

  const handleCopyTsv = async () => {
    if (currentAudit.packages.length === 0) return false;
    const tsv = buildAuditTsv(currentAudit);
    if (clipboard && typeof clipboard.writeText === 'function') {
      await clipboard.writeText(tsv);
      statusMessage.textContent = 'Audit TSV copied to clipboard.';
      return true;
    }
    statusMessage.textContent = 'Clipboard API unavailable; use Download Audit CSV instead.';
    return false;
  };

  auditBtn.addEventListener('click', () => {
    runAudit(jsonInput.value, { clearedByUser: false, fileName: lastFileName });
  });
  loadSampleBtn.addEventListener('click', handleLoadSample);
  clearAllBtn.addEventListener('click', handleClearAll);
  downloadCsvBtn.addEventListener('click', handleDownloadCsv);
  copyTsvBtn.addEventListener('click', handleCopyTsv);

  includeDevToggle.addEventListener('change', () => {
    prefs = { includeDev: Boolean(includeDevToggle.checked), clearedByUser: prefs.clearedByUser };
    savePersistedPrefs(storage, prefs);
    if (jsonInput.value.trim() !== '') {
      runAudit(jsonInput.value, { clearedByUser: false, fileName: lastFileName });
    }
  });

  if (dropZone && fileInput) {
    dropZone.addEventListener('click', () => fileInput.click());
    dropZone.addEventListener('dragover', (e) => {
      e.preventDefault();
      dropZone.classList.add('is-dragover');
    });
    dropZone.addEventListener('dragleave', () => {
      dropZone.classList.remove('is-dragover');
    });
    dropZone.addEventListener('drop', async (e) => {
      e.preventDefault();
      dropZone.classList.remove('is-dragover');
      const file = e.dataTransfer?.files?.[0];
      if (!file) return;
      const text = await file.text();
      jsonInput.value = text;
      runAudit(text, { clearedByUser: false, fileName: file.name, notice: `Audited ${file.name}.` });
    });
    fileInput.addEventListener('change', async () => {
      const file = fileInput.files?.[0];
      if (!file) return;
      const text = await file.text();
      jsonInput.value = text;
      runAudit(text, { clearedByUser: false, fileName: file.name, notice: `Audited ${file.name}.` });
    });
  }

  // Initial state: never auto-reinject sample data (P-04)
  if (prefs.recoveredFromCorrupt) {
    savePersistedPrefs(storage, { includeDev: false, clearedByUser: false });
    renderAudit(
      currentAudit,
      'Recovered cleanly from corrupted localStorage preferences.',
      false
    );
  } else {
    renderAudit(
      currentAudit,
      prefs.clearedByUser
        ? 'Cleared state preserved (no automatic sample reinjection).'
        : 'Drop or paste package-lock.json (v2/v3) to start.',
      false
    );
  }

  return {
    getPrefs: () => prefs,
    getAudit: () => currentAudit,
    runAudit,
    handleLoadSample,
    handleClearAll,
    handleDownloadCsv,
    handleCopyTsv,
  };
}

if (typeof document !== 'undefined' && typeof window !== 'undefined') {
  mountWorkbench();
}
