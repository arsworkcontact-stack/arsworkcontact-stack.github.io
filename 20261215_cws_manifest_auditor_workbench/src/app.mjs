/**
 * DOM & Storage controller for Chrome Extension manifest.json Workbench.
 * Uses textContent-only DOM node rendering (zero HTML string injection).
 */

import {
  SAMPLE_MANIFEST_JSON,
  auditChromeManifest,
  buildJustificationPreview,
  buildManifestAuditCsv,
  buildManifestAuditTsv,
  loadPersistedState,
  savePersistedState
} from './engine.mjs';

function clearChildren(el) {
  if (!el) return;
  while (el.firstChild) {
    el.removeChild(el.firstChild);
  }
}

export function initApp({
  doc = typeof document !== 'undefined' ? document : null,
  storage = typeof window !== 'undefined' ? window.localStorage : null,
  clipboard = typeof navigator !== 'undefined' ? navigator.clipboard : null,
  downloadCsv = null
} = {}) {
  if (!doc) {
    return null;
  }

  const els = {
    input: doc.getElementById('manifest-input'),
    fileInput: doc.getElementById('manifest-file'),
    loadSampleBtn: doc.getElementById('btn-load-sample'),
    clearBtn: doc.getElementById('btn-clear'),
    statusBanner: doc.getElementById('status-banner'),
    metaLine: doc.getElementById('manifest-meta'),
    findingsBody: doc.getElementById('findings-tbody'),
    emptyState: doc.getElementById('findings-empty'),
    previewCount: doc.getElementById('preview-count'),
    previewOutput: doc.getElementById('preview-output'),
    copyPreviewBtn: doc.getElementById('btn-copy-preview'),
    downloadCsvBtn: doc.getElementById('btn-download-csv'),
    copyTsvBtn: doc.getElementById('btn-copy-tsv'),
    exportReason: doc.getElementById('export-disabled-reason')
  };

  let lastAudit = auditChromeManifest({ jsonText: '' });
  let lastPreview = buildJustificationPreview(lastAudit, { limit: 5 });

  function setStatus(message, kind = 'neutral') {
    if (!els.statusBanner) return;
    els.statusBanner.textContent = message;
    els.statusBanner.dataset.kind = kind;
  }

  function renderFindings(auditResult) {
    if (!els.findingsBody) return;
    clearChildren(els.findingsBody);

    if (!auditResult.ok || auditResult.findings.length === 0) {
      if (els.emptyState) {
        els.emptyState.hidden = false;
        els.emptyState.textContent =
          auditResult.status === 'INVALID_MANIFEST_JSON'
            ? auditResult.errorMessage
            : 'No manifest loaded. Paste manifest.json or upload a file to run the 1-second audit.';
      }
      return;
    }

    if (els.emptyState) {
      els.emptyState.hidden = true;
      els.emptyState.textContent = '';
    }

    for (const item of auditResult.findings) {
      const tr = doc.createElement('tr');

      const tdKey = doc.createElement('td');
      const codeEl = doc.createElement('code');
      codeEl.textContent = item.key_or_permission;
      tdKey.appendChild(codeEl);

      const tdCat = doc.createElement('td');
      tdCat.textContent = item.category;

      const tdRisk = doc.createElement('td');
      const riskSpan = doc.createElement('span');
      riskSpan.className = `risk-label risk-${item.risk_level.toLowerCase()}`;
      riskSpan.textContent = item.risk_level;
      tdRisk.appendChild(riskSpan);

      const tdAlt = doc.createElement('td');
      tdAlt.textContent = item.least_privilege_alternative;

      const tdJust = doc.createElement('td');
      tdJust.textContent = item.justification_draft;

      tr.appendChild(tdKey);
      tr.appendChild(tdCat);
      tr.appendChild(tdRisk);
      tr.appendChild(tdAlt);
      tr.appendChild(tdJust);

      els.findingsBody.appendChild(tr);
    }
  }

  function renderPreview(preview) {
    if (els.previewCount) {
      if (preview.totalCount === 0) {
        els.previewCount.textContent = '0 permissions detected.';
      } else {
        els.previewCount.textContent = `Showing top ${preview.shownCount} of ${preview.totalCount} permission/host entries (${preview.remainingCount} omitted in free preview).`;
      }
    }
    if (els.previewOutput) {
      els.previewOutput.value = preview.previewText;
    }
  }

  function updateExportControls(auditResult, preview) {
    const hasFindings = Boolean(auditResult.ok && auditResult.findings.length > 0);
    const hasPreview = Boolean(preview && preview.shownCount > 0);

    if (els.downloadCsvBtn) {
      els.downloadCsvBtn.disabled = !hasFindings;
    }
    if (els.copyTsvBtn) {
      els.copyTsvBtn.disabled = !hasFindings;
    }
    if (els.copyPreviewBtn) {
      els.copyPreviewBtn.disabled = !hasPreview;
    }

    if (els.exportReason) {
      if (!hasFindings) {
        els.exportReason.textContent =
          auditResult.status === 'INVALID_MANIFEST_JSON'
            ? 'Export disabled: fix invalid manifest.json before exporting.'
            : 'Export disabled: paste or load a manifest.json with at least 1 finding to enable CSV/TSV export.';
      } else {
        els.exportReason.textContent = `Ready to export ${auditResult.findings.length} audit row(s) as CSV or TSV.`;
      }
    }
  }

  function runAudit(jsonText) {
    lastAudit = auditChromeManifest({ jsonText });
    lastPreview = buildJustificationPreview(lastAudit, { limit: 5 });

    if (els.metaLine) {
      if (lastAudit.ok && lastAudit.manifestSummary) {
        const mv =
          lastAudit.manifestSummary.manifestVersion === null
            ? 'missing'
            : String(lastAudit.manifestSummary.manifestVersion);
        els.metaLine.textContent = `Extension: ${lastAudit.manifestSummary.name} | Version: ${lastAudit.manifestSummary.version} | MV: ${mv} | Findings: ${lastAudit.findings.length}`;
      } else {
        els.metaLine.textContent = 'No valid manifest parsed yet.';
      }
    }

    if (lastAudit.status === 'INVALID_MANIFEST_JSON') {
      setStatus(`INVALID_MANIFEST_JSON — ${lastAudit.errorMessage}`, 'error');
    } else if (lastAudit.status === 'EMPTY') {
      setStatus('Workspace empty. Paste manifest.json or upload a local file.', 'neutral');
    } else if (lastAudit.suspiciousMetadataCount > 0) {
      setStatus(
        `Audited ${lastAudit.findings.length} item(s). Warning: ${lastAudit.suspiciousMetadataCount} SUSPICIOUS_METADATA_STRING item(s) sanitized.`,
        'error'
      );
    } else {
      setStatus(
        `Audited ${lastAudit.findings.length} item(s) locally in browser. Zero data sent externally.`,
        'ok'
      );
    }

    renderFindings(lastAudit);
    renderPreview(lastPreview);
    updateExportControls(lastAudit, lastPreview);

    return { audit: lastAudit, preview: lastPreview };
  }

  function clearWorkspace() {
    if (els.input) {
      els.input.value = '';
    }
    savePersistedState(storage, { clearedByUser: true });
    return runAudit('');
  }

  function loadSample() {
    if (els.input) {
      els.input.value = SAMPLE_MANIFEST_JSON;
    }
    savePersistedState(storage, { clearedByUser: false });
    return runAudit(SAMPLE_MANIFEST_JSON);
  }

  if (els.input) {
    els.input.addEventListener('input', () => {
      const val = els.input.value;
      if (val.trim().length > 0) {
        savePersistedState(storage, { clearedByUser: false });
      }
      runAudit(val);
    });
  }

  if (els.fileInput) {
    els.fileInput.addEventListener('change', (ev) => {
      const file = ev.target && ev.target.files ? ev.target.files[0] : null;
      if (!file) return;
      if (typeof file.text === 'function') {
        file.text().then((text) => {
          if (els.input) {
            els.input.value = text;
          }
          savePersistedState(storage, { clearedByUser: false });
          runAudit(text);
        });
      }
    });
  }

  if (els.loadSampleBtn) {
    els.loadSampleBtn.addEventListener('click', () => {
      loadSample();
    });
  }

  if (els.clearBtn) {
    els.clearBtn.addEventListener('click', () => {
      clearWorkspace();
    });
  }

  if (els.downloadCsvBtn) {
    els.downloadCsvBtn.addEventListener('click', () => {
      const csv = buildManifestAuditCsv(lastAudit);
      if (!csv) return;
      if (typeof downloadCsv === 'function') {
        downloadCsv(csv, 'cws_manifest_audit.csv');
        setStatus('Downloaded cws_manifest_audit.csv.', 'ok');
        return;
      }
      if (typeof Blob !== 'undefined' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = doc.createElement('a');
        a.href = url;
        a.download = 'cws_manifest_audit.csv';
        doc.body.appendChild(a);
        a.click();
        doc.body.removeChild(a);
        URL.revokeObjectURL(url);
        setStatus('Downloaded cws_manifest_audit.csv.', 'ok');
      }
    });
  }

  if (els.copyTsvBtn) {
    els.copyTsvBtn.addEventListener('click', async () => {
      const tsv = buildManifestAuditTsv(lastAudit);
      if (!tsv) return;
      if (clipboard && typeof clipboard.writeText === 'function') {
        try {
          await clipboard.writeText(tsv);
          setStatus('Copied TSV audit table to clipboard.', 'ok');
        } catch {
          setStatus('Clipboard write failed. Use CSV download instead.', 'error');
        }
      }
    });
  }

  if (els.copyPreviewBtn) {
    els.copyPreviewBtn.addEventListener('click', async () => {
      if (!lastPreview || !lastPreview.previewText) return;
      if (clipboard && typeof clipboard.writeText === 'function') {
        try {
          await clipboard.writeText(lastPreview.previewText);
          setStatus('Copied Top-5 Permission Justification preview to clipboard.', 'ok');
        } catch {
          setStatus('Clipboard write failed. Select and copy the preview box manually.', 'error');
        }
      }
    });
  }

  // Initial state hydration (P-03 / P-04: never re-inject sample after user clear)
  const persisted = loadPersistedState(storage);
  if (persisted.clearedByUser) {
    if (els.input) {
      els.input.value = '';
    }
    runAudit('');
  } else {
    if (els.input && els.input.value.trim().length === 0) {
      els.input.value = SAMPLE_MANIFEST_JSON;
    }
    runAudit(els.input ? els.input.value : SAMPLE_MANIFEST_JSON);
  }

  return {
    runAudit,
    clearWorkspace,
    loadSample,
    getLastAudit: () => lastAudit,
    getLastPreview: () => lastPreview
  };
}

if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => initApp());
  } else {
    initApp();
  }
}
