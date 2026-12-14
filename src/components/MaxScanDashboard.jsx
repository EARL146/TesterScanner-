import React, { useState } from 'react';
import { Check, FileArchive, Loader2, Play, RefreshCw, ShieldAlert } from 'lucide-react';

export default function MaxScanDashboard({
  report,
  isScanning,
  scanError,
  onRunScan,
  previewMode = false,
  promptPreview,
  promptCopied,
  onCopyPrompt,
  onDownloadZip,
  isExportingZip = false
}) {
  const [showAllFindings, setShowAllFindings] = useState(false);
  const [showAllEndpoints, setShowAllEndpoints] = useState(false);

  const scan = report?.secretScan || null;
  const maxAudit = report?.maxAudit || null;
  const executive = maxAudit?.executiveSummary || null;
  const summary = scan?.summary || {};
  const findings = scan?.findings || [];
  const endpoints = scan?.apiInventory?.endpoints || [];
  const coverage = scan?.coverage || {};
  const host = report?.host || 'this domain';
  const exposedSecretsCount = Number(summary.confirmedSecrets || 0) + Number(summary.sensitiveConfigs || 0);
  const visibleFindings = showAllFindings ? findings : findings.slice(0, 5);
  const visibleEndpoints = showAllEndpoints ? endpoints : endpoints.slice(0, 5);

  return <section className="max-scan-dashboard" aria-label="Max security audit and frontend scan">
    <div className="max-scan-metrics" aria-label="Max security audit metrics">
      <article><span>SECURITY SCORE</span><strong>{executive ? `${executive.score}/100 (${executive.grade})` : '—'}</strong></article>
      <article><span>JS BUNDLES SCANNED</span><strong>{summary.jsFilesInspected ?? 0}</strong></article>
      <article><span>PUBLIC API ENDPOINTS</span><strong>{summary.apiEndpointCount ?? endpoints.length}</strong></article>
      <article><span>EXPOSED SECRETS / MAPS</span><strong>{exposedSecretsCount} / {maxAudit?.sourceMaps?.exposedCount ?? 0}</strong></article>
    </div>

    {!scan && <div className={`max-scan-ready${previewMode ? ' max-scan-ready--preview' : ''}`} role="status">
      <div><b>{previewMode ? `Local preview for ${host}` : `Ready to run Max security audit for ${host}`}</b><p>{previewMode ? 'Preview only. Payment and scan requests are disabled here.' : 'TesterScan Max inspects public JS bundles, key public routes, .js.map source maps, TLS/SSL posture, and DNS SPF/DKIM/DMARC records.'}</p></div>
      <button type="button" className="button button--primary" onClick={onRunScan} disabled={previewMode || isScanning}>
        {previewMode ? 'Scan disabled in preview' : isScanning ? <><Loader2 size={15} className="spin" /> Running Max audit…</> : <><Play size={15} /> Run Max audit</>}
      </button>
    </div>}

    {scan && <div className="max-scan-result-line">
      <span>
        {exposedSecretsCount === 0
          ? `Scanned ${summary.jsFilesInspected ?? 0} JS bundles — 0 exposed secrets detected.`
          : `${summary.statusLabel || 'Audit complete'} · ${summary.totalAssetsInspected ?? 0} assets inspected`}
      </span>
      <button type="button" className="button button--secondary button--small" onClick={onRunScan} disabled={previewMode || isScanning}>
        {previewMode ? 'Preview only' : isScanning ? <><Loader2 size={14} className="spin" /> Scanning…</> : <><RefreshCw size={14} /> Re-run audit</>}
      </button>
    </div>}

    {scanError && <div className="form-error secret-error" role="alert"><ShieldAlert size={15} /><span>{scanError}</span></div>}

    <div className="max-scan-main-grid">
      <section className="max-scan-panel max-scan-evidence">
        <div className="max-scan-panel__heading"><h2>MASKED EVIDENCE BY RISK</h2><span>Target <i /> Value</span></div>
        {findings.length ? <>
          <div className="max-scan-evidence__rows">{visibleFindings.map((item) => (
            <article className="max-scan-evidence__row" key={item.id}>
              <div className="max-scan-evidence__risk"><span className={`max-scan-risk max-scan-risk--${String(item.severity || 'info').toLowerCase()}`}>{item.severity || 'INFO'}</span><span>{item.title}</span></div>
              <code>{item.file || 'unknown asset'}{item.line ? `:${item.line}` : ''}</code>
              <code className="max-scan-evidence__masked">{item.maskedEvidence || 'Value redacted'}</code>
            </article>
          ))}</div>
          {findings.length > 5 && (
            <button type="button" className="max-scan-toggle-more" onClick={() => setShowAllFindings((prev) => !prev)}>
              {showAllFindings ? 'Show fewer findings' : `Show all ${findings.length} findings`}
            </button>
          )}
        </> : <div className="max-scan-empty"><Check size={15} /><span>{scan ? `Scanned ${summary.jsFilesInspected ?? 0} JS bundles — 0 exposed secrets detected.` : 'Evidence appears here after the Max audit runs.'}</span></div>}
      </section>

      <div className="max-scan-side-panels">
        <section className="max-scan-panel max-scan-endpoints">
          <h2>PUBLIC API ENDPOINTS</h2>
          {endpoints.length ? <>
            <ul>{visibleEndpoints.map((endpoint, index) => <li key={`${endpoint.method}-${endpoint.path}-${index}`}><span>{endpoint.method || 'GET'}</span><code>{endpoint.path}</code></li>)}</ul>
            {endpoints.length > 5 && (
              <button type="button" className="max-scan-toggle-more" onClick={() => setShowAllEndpoints((prev) => !prev)}>
                {showAllEndpoints ? 'Show fewer endpoints' : `Show all ${endpoints.length} endpoints`}
              </button>
            )}
          </> : <p>{scan ? 'No static API routes were extracted from inspected assets.' : 'Discovered endpoints will appear here after scanning.'}</p>}
        </section>

        {maxAudit && (
          <section className="max-scan-panel max-scan-limits">
            <h2>MAX AUDIT TELEMETRY</h2>
            <ul>
              <li><Check size={14} /> TLS Issuer: {maxAudit.tlsAudit?.issuer || 'Verified HTTPS'}</li>
              <li><Check size={14} /> Email Auth: SPF {maxAudit.emailAudit?.spf?.present ? 'OK' : 'Missing'} · DMARC {maxAudit.emailAudit?.dmarc?.present ? maxAudit.emailAudit.dmarc.policy : 'Missing'}</li>
              <li><Check size={14} /> Source Maps: {maxAudit.sourceMaps?.exposedCount ?? 0} exposed ({maxAudit.sourceMaps?.checkedCount ?? 0} checked)</li>
              <li><Check size={14} /> Routes Audited: {(maxAudit.routes || []).length} public endpoints</li>
            </ul>
          </section>
        )}

        <section className="max-scan-panel max-scan-limits">
          <h2>COVERAGE &amp; LIMITS</h2>
          <ul>
            <li><Check size={14} /> Same-origin public JS bundles &amp; .js.map checks</li>
            <li><Check size={14} /> Detected values strictly masked in output</li>
            <li><Check size={14} /> Passive inspection · no active exploits</li>
          </ul>
          {coverage.skippedFiles?.length > 0 && <small>{coverage.skippedFiles.length} assets were skipped within scan limits.</small>}
        </section>
      </div>
    </div>

    <section className="max-scan-prompt-panel">
      <div className="max-scan-prompt-panel__copy"><h2>COPY-READY MAX AI FIX PROMPT</h2><p>{promptPreview}</p></div>
      <div style={{ display: 'flex', gap: '8px', flexWrap: 'wrap' }}>
        {onDownloadZip && (
          <button type="button" className="button button--secondary" onClick={onDownloadZip} disabled={isExportingZip}>
            {isExportingZip ? <><Loader2 size={14} className="spin" /> Building ZIP…</> : <><FileArchive size={14} /> Download .zip bundle</>}
          </button>
        )}
        <button type="button" className="button button--primary" onClick={onCopyPrompt}>{promptCopied ? 'Copied' : 'Copy prompt'}</button>
      </div>
    </section>

    <p className="max-scan-includes-note">Includes Report-Only CSP configs, max.md report, Gitleaks CI guardrails, verify-headers.sh, and downloadable .zip remediation bundle.</p>
  </section>;
}
