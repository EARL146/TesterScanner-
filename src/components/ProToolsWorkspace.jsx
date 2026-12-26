import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDownToLine, ArrowLeft, ArrowUpRight, Check, Copy,
  FileArchive, FileCode2, Info, Loader2
} from 'lucide-react';
import { Link } from '../lib/router';
import {
  downloadPaidMaxZipBundle,
  fetchPaidAiPrompt,
  fetchPaidMarkdownReport,
  formatDate,
  runMaxAudit,
  runSecretScan
} from '../services/securityApi';
import { buildRemediationSnippets } from '../services/remediationBuilder';
import SecretExposureSection from './SecretExposureSection';
import { christmasOffer } from '../lib/christmas';
import { ChristmasPrice } from './ChristmasOffer';

function writeClipboard(value) {
  if (navigator.clipboard?.writeText) return navigator.clipboard.writeText(value);
  const field = document.createElement('textarea');
  field.value = value;
  field.setAttribute('readonly', '');
  field.style.position = 'fixed';
  field.style.left = '-9999px';
  document.body.appendChild(field);
  field.select();
  const copied = document.execCommand('copy');
  field.remove();
  if (!copied) throw new Error('Clipboard access is unavailable.');
  return Promise.resolve();
}

function triggerMarkdownBlobDownload(markdown, filename) {
  const blob = new Blob([markdown], { type: 'text/markdown; charset=utf-8' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = filename;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 0);
}

export default function ProToolsWorkspace({
  report,
  receipt,
  receiptVerified,
  verifyingReceipt,
  tier,
  paywallConfig,
  requestedTier,
  isProcessingPay,
  statusNote,
  payError,
  previewMode = false,
  onStartCheckout,
  onSecretScanCompleted,
  onReportEnriched,
  onInvalidReceipt
}) {
  const host = report?.host || 'your-domain.com';
  const activeTier = tier === 'max' ? 'max' : 'pro';
  const [activeView, setActiveView] = useState(activeTier === 'max' ? 'scan' : 'remediation');

  useEffect(() => {
    if (activeTier === 'max') setActiveView('scan');
  }, [activeTier]);

  const [activePlatform, setActivePlatform] = useState('cloudflare');
  const [copiedCode, setCopiedCode] = useState(false);
  const [copiedPrompt, setCopiedPrompt] = useState(false);
  const [copiedCaa, setCopiedCaa] = useState(false);
  const [copyError, setCopyError] = useState('');
  const [isExportingPrompt, setIsExportingPrompt] = useState(false);
  const [isExportingMd, setIsExportingMd] = useState(false);
  const [isExportingZip, setIsExportingZip] = useState(false);
  const [isAutoScanning, setIsAutoScanning] = useState(false);
  const autoRunRef = useRef('');

  // Auto-execute frontendScan (Pro + Max) and maxAudit (Max only) so paid outputs are never "Not run" or "Pending".
  useEffect(() => {
    if (previewMode || !receiptVerified || !report?.url) return;
    const needsSecretScan = !report.secretScan;
    const needsMaxAudit = activeTier === 'max' && !report.maxAudit;
    if (!needsSecretScan && !needsMaxAudit) return;

    const runKey = `${report.id || host}:${activeTier}:${needsSecretScan}:${needsMaxAudit}`;
    if (autoRunRef.current === runKey) return;
    autoRunRef.current = runKey;

    let cancelled = false;
    setIsAutoScanning(true);

    (async () => {
      try {
        let secretScan = report.secretScan || null;
        if (!secretScan) {
          secretScan = await runSecretScan({
            url: report.url,
            authorized: true,
            orderId: receipt?.orderId,
            orderToken: receipt?.orderToken
          });
          if (cancelled) return;
          onSecretScanCompleted?.(secretScan);
        }

        if (activeTier === 'max' && !report.maxAudit) {
          const maxAudit = await runMaxAudit({
            url: report.url,
            report: { ...report, secretScan },
            secretScan,
            authorized: true,
            orderId: receipt?.orderId,
            orderToken: receipt?.orderToken
          });
          if (cancelled) return;
          onReportEnriched?.({ secretScan, maxAudit });
        }
      } catch (error) {
        if (!cancelled && error?.status === 403) {
          setCopyError(error.message);
        }
      } finally {
        if (!cancelled) setIsAutoScanning(false);
      }
    })();

    return () => { cancelled = true; };
  }, [previewMode, receiptVerified, report?.id, report?.url, report?.secretScan, report?.maxAudit, activeTier, host, receipt?.orderId, receipt?.orderToken, onSecretScanCompleted, onReportEnriched]);

  const snippets = useMemo(() => buildRemediationSnippets(report), [report]);
  const currentSnippet = snippets.find((snippet) => snippet.id === activePlatform) || snippets[0];
  const existingCaa = report?.dns?.caa || [];
  const caaText = existingCaa.length
    ? existingCaa.join('\n')
    : '0 issue "letsencrypt.org"\n0 issue "pki.goog"';
  const secretSummary = report?.secretScan?.summary || {};
  const exposedSecretCount = Number(secretSummary.confirmedSecrets || 0) + Number(secretSummary.sensitiveConfigs || 0);
  const promptPreview = report?.secretScan
    ? (exposedSecretCount > 0
        ? `Review ${exposedSecretCount} masked credential pattern(s), audit ${secretSummary.apiEndpointCount ?? 0} public API endpoint(s), and apply Report-Only CSP, HSTS, and CAA guidance for ${host}.`
        : `Scanned ${secretSummary.jsFilesInspected ?? 0} JS bundles — 0 exposed secrets detected. Apply Report-Only CSP, HSTS, and CAA guidance for ${host}.`)
    : `Running frontend scan & preparing ${activeTier === 'max' ? 'Max' : 'Pro'} AI remediation prompt for ${host}…`;

  const copyValue = async (value, setCopied) => {
    setCopyError('');
    try {
      await writeClipboard(value);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      setCopyError('Could not copy. Try again or open TesterScan over HTTPS.');
    }
  };

  const handleCopyPaidPrompt = async () => {
    setCopyError('');
    setIsExportingPrompt(true);
    try {
      const payload = await fetchPaidAiPrompt({
        report,
        tier: activeTier,
        orderId: receipt?.orderId,
        orderToken: receipt?.orderToken
      });
      if (payload.secretScan || payload.maxAudit) {
        onReportEnriched?.({
          ...(payload.secretScan ? { secretScan: payload.secretScan } : {}),
          ...(payload.maxAudit ? { maxAudit: payload.maxAudit } : {})
        });
      }
      await writeClipboard(payload.prompt);
      setCopiedPrompt(true);
      window.setTimeout(() => setCopiedPrompt(false), 1800);
    } catch (error) {
      setCopyError(error instanceof Error ? error.message : 'Could not copy AI fix prompt.');
    } finally {
      setIsExportingPrompt(false);
    }
  };

  const handleDownloadPaidMarkdown = async () => {
    setCopyError('');
    setIsExportingMd(true);
    try {
      const payload = await fetchPaidMarkdownReport({
        report,
        tier: activeTier,
        orderId: receipt?.orderId,
        orderToken: receipt?.orderToken
      });
      if (payload.secretScan || payload.maxAudit) {
        onReportEnriched?.({
          ...(payload.secretScan ? { secretScan: payload.secretScan } : {}),
          ...(payload.maxAudit ? { maxAudit: payload.maxAudit } : {})
        });
      }
      triggerMarkdownBlobDownload(payload.markdown, payload.filename || `testerscan-${activeTier}-${host}.md`);
    } catch (error) {
      setCopyError(error instanceof Error ? error.message : 'Could not export Markdown report.');
    } finally {
      setIsExportingMd(false);
    }
  };

  const handleDownloadMaxZip = async () => {
    if (activeTier !== 'max') return;
    setCopyError('');
    setIsExportingZip(true);
    try {
      await downloadPaidMaxZipBundle({
        report,
        orderId: receipt?.orderId,
        orderToken: receipt?.orderToken
      });
    } catch (error) {
      setCopyError(error instanceof Error ? error.message : 'Could not export Max ZIP bundle.');
    } finally {
      setIsExportingZip(false);
    }
  };

  const isRemediation = activeTier === 'pro' || activeView === 'remediation';
  const pageTitle = activeTier === 'max'
    ? (isRemediation ? 'Max remediation & configs' : 'Max security audit')
    : 'Pro remediation';
  const eyebrow = activeTier === 'max'
    ? (isRemediation ? 'REPORT / MAX REMEDIATION' : 'REPORT / MAX SECURITY AUDIT')
    : 'REPORT / PRO REMEDIATION';
  const targetNote = activeTier === 'max'
    ? `TARGET: ${host} · MAX ACTIVE · Multi-route, TLS, Email & Frontend audit`
    : `TARGET: ${host} · PRO ACTIVE · 5 Report-Only CSP configs & frontend scan`;

  return <section className="paid-tools-workspace">
    <img className="paid-tools-workspace__mark" src="/assets/logo-icon.svg" alt="" aria-hidden="true" />
    <header className="paid-tools-header">
      <div className="paid-tools-header__title">
        <span className="section-kicker">{eyebrow}</span>
        <h1>{pageTitle}</h1>
        <p>{targetNote} <i /> {formatDate(report?.assessedAt)}</p>
        {isAutoScanning && <span className="paid-tools-preview-note"><Loader2 size={12} className="spin" /> RUNNING AUTOMATED FRONTEND SCAN…</span>}
      </div>
      <div className="paid-tools-header__actions">
        {activeTier === 'max' && <div className="paid-tools-view-tabs" role="tablist" aria-label="Max tools views">
          <button type="button" role="tab" aria-selected={isRemediation} className={isRemediation ? 'is-active' : ''} onClick={() => setActiveView('remediation')}>Remediation &amp; Configs</button>
          <button type="button" role="tab" aria-selected={!isRemediation} className={!isRemediation ? 'is-active' : ''} onClick={() => setActiveView('scan')}>Max Audit &amp; Scan</button>
        </div>}
        <Link className="button button--secondary button--small" to={`/reports/${encodeURIComponent(report?.id || '')}`}><ArrowLeft size={14} /> Back to report</Link>
        <button type="button" className="button button--secondary button--small" onClick={handleDownloadPaidMarkdown} disabled={isExportingMd}>
          {isExportingMd ? <><Loader2 size={14} className="spin" /> Exporting…</> : <><ArrowDownToLine size={14} /> Download {activeTier}.md</>}
        </button>
        {activeTier === 'max' && (
          <button type="button" className="button button--primary button--small" onClick={handleDownloadMaxZip} disabled={isExportingZip}>
            {isExportingZip ? <><Loader2 size={14} className="spin" /> Building ZIP…</> : <><FileArchive size={14} /> Download .zip</>}
          </button>
        )}
        {activeTier === 'pro' && (
          <button type="button" className="button button--primary button--small" onClick={handleCopyPaidPrompt} disabled={isExportingPrompt}>
            {isExportingPrompt ? <><Loader2 size={14} className="spin" /> Preparing…</> : copiedPrompt ? <><Check size={14} /> Prompt copied</> : <><Copy size={14} /> Copy AI fix prompt</>}
          </button>
        )}
      </div>
    </header>

    {isRemediation ? <div className="pro-remediation-grid">
      <section className="pro-remediation-config">
        <div className="pro-remediation-config__heading"><h2>PLATFORM SERVER CONFIGS (REPORT-ONLY CSP)</h2><span>{snippets.length} platform configs ready</span></div>
        <div className="pro-remediation-platform-tabs" role="tablist" aria-label="Platform server configurations">
          {snippets.map((snippet) => <button key={snippet.id} type="button" role="tab" aria-selected={snippet.id === currentSnippet.id} className={snippet.id === currentSnippet.id ? 'is-active' : ''} onClick={() => { setActivePlatform(snippet.id); setCopiedCode(false); }}>{snippet.label}</button>)}
        </div>
        <div className="pro-remediation-code-panel">
          <div className="pro-remediation-code-panel__bar"><span><FileCode2 size={14} /> {currentSnippet.filename}</span><button type="button" onClick={() => copyValue(currentSnippet.code, setCopiedCode)}>{copiedCode ? <><Check size={13} /> Copied</> : <><Copy size={13} /> Copy config</>}</button></div>
          <pre><code>{currentSnippet.code}</code></pre>
        </div>
      </section>

      <aside className="pro-remediation-side">
        <section className="pro-ai-prompt-card">
          <div><span className="section-kicker">COPY-READY AI FIX PROMPT</span><p>{promptPreview}</p></div>
          <button type="button" className="button button--primary" onClick={handleCopyPaidPrompt} disabled={isExportingPrompt}>
            {isExportingPrompt ? <><Loader2 size={14} className="spin" /> Preparing…</> : copiedPrompt ? <><Check size={14} /> Copied</> : 'Copy prompt'}
          </button>
        </section>

        {activeTier === 'pro' && <section className="pro-max-upgrade-card">
          <div className="pro-max-upgrade-card__heading"><b>MAX · FULL AUDIT + ZIP BUNDLE</b><span>UPGRADE</span></div>
          <div className="pro-max-upgrade-card__price">{christmasOffer ? <ChristmasPrice original="₱290" /> : <><strong>₱290</strong><small>~$5 USD · 30 days</small></>}</div>
          <p>Unlock 0–100 Executive Score, multi-route &amp; .js.map audit, TLS/SSL, SPF/DKIM/DMARC, CI/CD guardrails, verify-headers.sh, and the .zip remediation bundle.</p>
          <button type="button" className="button button--primary" onClick={() => onStartCheckout?.('max')} disabled={isProcessingPay}>
            {isProcessingPay && requestedTier === 'max' ? <><Loader2 size={14} className="spin" /> {statusNote || 'Opening checkout…'}</> : <>Upgrade to Max <ArrowUpRight size={15} /></>}
          </button>
          <small className="pro-max-upgrade-card__note">{christmasOffer ? 'Your Christmas pass keeps its original expiry date.' : 'Pay via GCash, Maya, or QR Ph for instant Max unlock.'}</small>
        </section>}
      </aside>

      <section className="pro-remediation-extra">
        <article className="pro-remediation-info-card">
          <div className="pro-remediation-info-card__heading"><h2>CAA DNS SUGGESTION</h2><button type="button" onClick={() => copyValue(caaText, setCopiedCaa)}>{copiedCaa ? 'Copied' : 'Copy'}</button></div>
          <pre>{caaText}</pre>
          {existingCaa.length > 0 && <small>Existing public CAA records for this domain.</small>}
        </article>
        <article className="pro-remediation-info-card pro-remediation-info-card--csp">
          <h2>CSP GUIDANCE</h2>
          <p>Report-Only by default</p>
          <small>All templates use Content-Security-Policy-Report-Only first. Switch to Content-Security-Policy after confirming zero violations.</small>
        </article>
      </section>
    </div> : <SecretExposureSection
      report={report}
      receipt={receipt}
      receiptVerified={receiptVerified}
      verifyingReceipt={verifyingReceipt}
      paywallConfig={paywallConfig}
      entitlementTier={activeTier}
      requestedTier={requestedTier}
      isProcessingPay={isProcessingPay}
      statusNote={statusNote}
      payError={payError}
      onStartCheckout={onStartCheckout}
      onSecretScanCompleted={onSecretScanCompleted}
      onReportEnriched={onReportEnriched}
      onInvalidReceipt={onInvalidReceipt}
      variant="dashboard"
      previewMode={previewMode}
      promptPreview={promptPreview}
      promptCopied={copiedPrompt}
      onCopyPrompt={handleCopyPaidPrompt}
      onDownloadZip={handleDownloadMaxZip}
      isExportingZip={isExportingZip}
    />}

    {copyError && <div className="form-error remediation-error" role="alert">{copyError}</div>}
    <p className="paid-tools-workspace__footer"><Info size={14} /> Passive configuration guidance only · Review before deploying to production.</p>
  </section>;
}
