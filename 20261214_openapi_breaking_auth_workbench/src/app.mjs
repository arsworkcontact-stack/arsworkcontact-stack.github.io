/**
 * DOM & Storage controller for OpenAPI Breaking-Change & Auth-Gap Workbench.
 * Uses textContent-only DOM nodes (zero HTML string injection).
 */

import {
  SAMPLE_BASE_V1_JSON,
  SAMPLE_CURRENT_V2_JSON,
  auditOpenApiSpecs,
  buildBreakingChangesDraft,
  buildOpenApiAuditCsv,
  buildOpenApiAuditTsv,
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
  if (!doc) return null;

  const els = {
    currentInput: doc.getElementById('current-spec-input'),
    baseInput: doc.getElementById('base-spec-input'),
    currentFile: doc.getElementById('current-spec-file'),
    baseFile: doc.getElementById('base-spec-file'),
    loadSampleBtn: doc.getElementById('btn-load-sample'),
    clearBtn: doc.getElementById('btn-clear'),
    statusBanner: doc.getElementById('status-banner'),
    yamlHintBox: doc.getElementById('yaml-hint-box'),
    metaLine: doc.getElementById('spec-meta'),
    findingsBody: doc.getElementById('findings-tbody'),
    emptyState: doc.getElementById('findings-empty'),
    draftCount: doc.getElementById('draft-count'),
    draftOutput: doc.getElementById('draft-output'),
    copyDraftBtn: doc.getElementById('btn-copy-draft'),
    downloadCsvBtn: doc.getElementById('btn-download-csv'),
    copyTsvBtn: doc.getElementById('btn-copy-tsv'),
    exportReason: doc.getElementById('export-disabled-reason')
  };

  let lastAudit = auditOpenApiSpecs({ currentJsonText: '', baseJsonText: '' });
  let lastDraft = buildBreakingChangesDraft(lastAudit, { limit: 5 });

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
          auditResult.status === 'UNSUPPORTED_YAML_FORMAT' || auditResult.status === 'INVALID_OPENAPI_JSON'
            ? auditResult.errorMessage
            : auditResult.ok
              ? 'Zero auth gaps or breaking changes detected.'
              : 'Workspace empty. Paste Current (V2) openapi.json and optional Base (V1) openapi.json to audit.';
      }
      return;
    }

    if (els.emptyState) {
      els.emptyState.hidden = true;
      els.emptyState.textContent = '';
    }

    for (const item of auditResult.findings) {
      const tr = doc.createElement('tr');

      const tdEp = doc.createElement('td');
      const epCode = doc.createElement('code');
      epCode.textContent = item.endpoint;
      tdEp.appendChild(epCode);

      const tdRule = doc.createElement('td');
      const ruleCode = doc.createElement('code');
      ruleCode.textContent = item.rule_code;
      tdRule.appendChild(ruleCode);

      const tdSev = doc.createElement('td');
      const sevSpan = doc.createElement('span');
      sevSpan.className = `sev-label sev-${item.severity.toLowerCase()}`;
      sevSpan.textContent = item.severity;
      tdSev.appendChild(sevSpan);

      const tdSum = doc.createElement('td');
      tdSum.textContent = item.summary;

      const tdFix = doc.createElement('td');
      tdFix.textContent = item.remediation;

      tr.appendChild(tdEp);
      tr.appendChild(tdRule);
      tr.appendChild(tdSev);
      tr.appendChild(tdSum);
      tr.appendChild(tdFix);
      els.findingsBody.appendChild(tr);
    }
  }

  function renderDraft(draft) {
    if (els.draftCount) {
      els.draftCount.textContent =
        draft.totalCount === 0
          ? '0 findings for PR draft.'
          : `Showing top ${draft.shownCount} of ${draft.totalCount} finding(s) (${draft.remainingCount} omitted in free preview).`;
    }
    if (els.draftOutput) {
      els.draftOutput.value = draft.markdown;
    }
  }

  function updateExportControls(auditResult, draft) {
    const hasFindings = Boolean(auditResult.ok && auditResult.findings.length > 0);
    const hasDraft = Boolean(draft && draft.shownCount > 0);

    if (els.downloadCsvBtn) els.downloadCsvBtn.disabled = !hasFindings;
    if (els.copyTsvBtn) els.copyTsvBtn.disabled = !hasFindings;
    if (els.copyDraftBtn) els.copyDraftBtn.disabled = !hasDraft;

    if (els.exportReason) {
      if (!hasFindings) {
        if (auditResult.status === 'UNSUPPORTED_YAML_FORMAT') {
          els.exportReason.textContent = 'Export disabled: convert openapi.yaml to openapi.json using the 1-line command above.';
        } else if (auditResult.status === 'INVALID_OPENAPI_JSON') {
          els.exportReason.textContent = 'Export disabled: fix invalid openapi.json before exporting.';
        } else {
          els.exportReason.textContent = 'Export disabled: load an openapi.json with at least 1 finding to enable CSV/TSV export.';
        }
      } else {
        els.exportReason.textContent = `Ready to export ${auditResult.findings.length} finding(s) as CSV or TSV.`;
      }
    }
  }

  function runAudit(currentText, baseText) {
    lastAudit = auditOpenApiSpecs({ currentJsonText: currentText, baseJsonText: baseText });
    lastDraft = buildBreakingChangesDraft(lastAudit, { limit: 5 });

    if (els.yamlHintBox) {
      if (lastAudit.status === 'UNSUPPORTED_YAML_FORMAT' && lastAudit.yamlHint) {
        els.yamlHintBox.hidden = false;
        els.yamlHintBox.textContent = lastAudit.yamlHint;
      } else {
        els.yamlHintBox.hidden = true;
        els.yamlHintBox.textContent = '';
      }
    }

    if (els.metaLine) {
      if (lastAudit.ok && lastAudit.specSummary) {
        const s = lastAudit.specSummary;
        els.metaLine.textContent = `API: ${s.title} v${s.version} | OpenAPI ${s.openapiVersion} | Operations: ${s.operationCount} | Diff: ${s.diffMode ? 'V1 vs V2' : 'Single Spec'} | Findings: ${lastAudit.findings.length}`;
      } else {
        els.metaLine.textContent = 'No valid OpenAPI JSON parsed yet.';
      }
    }

    if (lastAudit.status === 'UNSUPPORTED_YAML_FORMAT') {
      setStatus(`UNSUPPORTED_YAML_FORMAT — ${lastAudit.errorMessage}`, 'error');
    } else if (lastAudit.status === 'INVALID_OPENAPI_JSON') {
      setStatus(`INVALID_OPENAPI_JSON — ${lastAudit.errorMessage}`, 'error');
    } else if (lastAudit.status === 'EMPTY') {
      setStatus('Workspace empty. Paste or upload openapi.json to run the 1-second audit.', 'neutral');
    } else if (lastAudit.suspiciousMetadataCount > 0) {
      setStatus(
        `Audited ${lastAudit.findings.length} finding(s). Warning: ${lastAudit.suspiciousMetadataCount} SUSPICIOUS_METADATA_STRING item(s) flagged.`,
        'error'
      );
    } else {
      setStatus(`Audited ${lastAudit.findings.length} finding(s) locally in browser. Zero data sent externally.`, 'ok');
    }

    renderFindings(lastAudit);
    renderDraft(lastDraft);
    updateExportControls(lastAudit, lastDraft);
    return { audit: lastAudit, draft: lastDraft };
  }

  function triggerFromInputs() {
    const cur = els.currentInput ? els.currentInput.value : '';
    const base = els.baseInput ? els.baseInput.value : '';
    if (cur.trim().length > 0 || base.trim().length > 0) {
      savePersistedState(storage, { clearedByUser: false });
    }
    return runAudit(cur, base);
  }

  function clearWorkspace() {
    if (els.currentInput) els.currentInput.value = '';
    if (els.baseInput) els.baseInput.value = '';
    savePersistedState(storage, { clearedByUser: true });
    return runAudit('', '');
  }

  function loadSample() {
    if (els.baseInput) els.baseInput.value = SAMPLE_BASE_V1_JSON;
    if (els.currentInput) els.currentInput.value = SAMPLE_CURRENT_V2_JSON;
    savePersistedState(storage, { clearedByUser: false });
    return runAudit(SAMPLE_CURRENT_V2_JSON, SAMPLE_BASE_V1_JSON);
  }

  if (els.currentInput) els.currentInput.addEventListener('input', triggerFromInputs);
  if (els.baseInput) els.baseInput.addEventListener('input', triggerFromInputs);

  const wireFile = (fileEl, targetTextarea) => {
    if (!fileEl) return;
    fileEl.addEventListener('change', (ev) => {
      const file = ev.target && ev.target.files ? ev.target.files[0] : null;
      if (!file || typeof file.text !== 'function') return;
      file.text().then((text) => {
        if (targetTextarea) targetTextarea.value = text;
        triggerFromInputs();
      });
    });
  };
  wireFile(els.currentFile, els.currentInput);
  wireFile(els.baseFile, els.baseInput);

  if (els.loadSampleBtn) els.loadSampleBtn.addEventListener('click', loadSample);
  if (els.clearBtn) els.clearBtn.addEventListener('click', clearWorkspace);

  if (els.downloadCsvBtn) {
    els.downloadCsvBtn.addEventListener('click', () => {
      const csv = buildOpenApiAuditCsv(lastAudit);
      if (!csv) return;
      if (typeof downloadCsv === 'function') {
        downloadCsv(csv, 'openapi_audit.csv');
        setStatus('Downloaded openapi_audit.csv.', 'ok');
        return;
      }
      if (typeof Blob !== 'undefined' && typeof URL !== 'undefined' && typeof URL.createObjectURL === 'function') {
        const blob = new Blob([csv], { type: 'text/csv;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = doc.createElement('a');
        a.href = url;
        a.download = 'openapi_audit.csv';
        doc.body.appendChild(a);
        a.click();
        doc.body.removeChild(a);
        URL.revokeObjectURL(url);
        setStatus('Downloaded openapi_audit.csv.', 'ok');
      }
    });
  }

  if (els.copyTsvBtn) {
    els.copyTsvBtn.addEventListener('click', async () => {
      const tsv = buildOpenApiAuditTsv(lastAudit);
      if (!tsv || !clipboard || typeof clipboard.writeText !== 'function') return;
      try {
        await clipboard.writeText(tsv);
        setStatus('Copied TSV audit table to clipboard.', 'ok');
      } catch {
        setStatus('Clipboard write failed. Use CSV download instead.', 'error');
      }
    });
  }

  if (els.copyDraftBtn) {
    els.copyDraftBtn.addEventListener('click', async () => {
      if (!lastDraft || !lastDraft.markdown || !clipboard || typeof clipboard.writeText !== 'function') return;
      try {
        await clipboard.writeText(lastDraft.markdown);
        setStatus('Copied BREAKING_CHANGES_DRAFT.md preview to clipboard.', 'ok');
      } catch {
        setStatus('Clipboard write failed. Copy from the preview box manually.', 'error');
      }
    });
  }

  // Hydrate initial state without re-injecting sample after user Clear (P-03 / P-04)
  const persisted = loadPersistedState(storage);
  if (persisted.clearedByUser) {
    if (els.currentInput) els.currentInput.value = '';
    if (els.baseInput) els.baseInput.value = '';
    runAudit('', '');
  } else {
    if (els.currentInput && els.currentInput.value.trim().length === 0) {
      els.currentInput.value = SAMPLE_CURRENT_V2_JSON;
    }
    if (els.baseInput && els.baseInput.value.trim().length === 0) {
      els.baseInput.value = SAMPLE_BASE_V1_JSON;
    }
    runAudit(
      els.currentInput ? els.currentInput.value : SAMPLE_CURRENT_V2_JSON,
      els.baseInput ? els.baseInput.value : SAMPLE_BASE_V1_JSON
    );
  }

  return {
    runAudit,
    clearWorkspace,
    loadSample,
    getLastAudit: () => lastAudit,
    getLastDraft: () => lastDraft
  };
}

if (typeof window !== 'undefined' && typeof document !== 'undefined') {
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', () => initApp());
  } else {
    initApp();
  }
}
