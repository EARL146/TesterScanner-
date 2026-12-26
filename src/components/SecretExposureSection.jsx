import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertCircle, AlertTriangle, ArrowUpRight, BadgeCheck, Check, Code2,
  FileCode2, Globe2, Info, KeyRound, Loader2, Lock, Play, RefreshCw, ShieldAlert, ShieldCheck, Sparkles
} from 'lucide-react';
import { describePlanUnavailable, runMaxAudit, runSecretScan } from '../services/securityApi';
import MaxScanDashboard from './MaxScanDashboard';
import { christmasOffer } from '../lib/christmas';
import { ChristmasPrice } from './ChristmasOffer';

const PRO_BENEFITS = [
  'Passive inspection of public, same-origin JavaScript bundles',
  'Public API endpoints and client-side configuration inventory',
  'Recognizable API keys, tokens, and service-role credential patterns',
  'Masked evidence grouped by risk, plus scan coverage and limitations',
  'Recommended next steps based on the findings'
];

function classifyHeading(classification) {
  if (classification === 'confirmed_secret') return 'Confirmed-looking secret patterns';
  if (classification === 'sensitive_config') return 'Potentially sensitive configurations';
  return 'Informational public keys';
}

export default function SecretExposureSection({
  report,
  receipt,
  receiptVerified,
  verifyingReceipt,
  paywallConfig,
  entitlementTier,
  requestedTier,
  isProcessingPay,
  statusNote,
  payError,
  onStartCheckout,
  onSecretScanCompleted,
  onReportEnriched,
  onInvalidReceipt,
  variant = 'default',
  previewMode = false,
  promptPreview = '',
  promptCopied = false,
  onCopyPrompt,
  onDownloadZip,
  isExportingZip = false
}) {
  const host = report?.host || '';
  const secretScan = report?.secretScan || null;
  const [activeTab, setActiveTab] = useState('inventory');
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState('');
  const autoScanAttempted = useRef(false);

  const groupedFindings = useMemo(() => {
    const items = secretScan?.findings || [];
    return {
      confirmed: items.filter((f) => f.classification === 'confirmed_secret'),
      sensitive: items.filter((f) => f.classification === 'sensitive_config'),
      informational: items.filter((f) => f.classification === 'informational')
    };
  }, [secretScan]);

  const handleRunSecretScan = async () => {
    if (!receipt || !receiptVerified || isScanning) return;
    setScanError('');
    setIsScanning(true);
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 38_000);
    try {
      const result = await runSecretScan({
        url: report.url,
        authorized: true,
        orderId: receipt?.orderId,
        orderToken: receipt?.orderToken,
        signal: controller.signal
      });
      onSecretScanCompleted(result);
      if (entitlementTier === 'max') {
        const maxAudit = await runMaxAudit({
          url: report.url,
          report: { ...report, secretScan: result },
          secretScan: result,
          authorized: true,
          orderId: receipt?.orderId,
          orderToken: receipt?.orderToken,
          signal: controller.signal
        }).catch(() => null);
        if (maxAudit) {
          onReportEnriched?.({ secretScan: result, maxAudit });
        }
      }
    } catch (error) {
      if (error?.status === 402 || error?.status === 403) {
        onInvalidReceipt?.(error.message);
      }
      if (error?.name === 'AbortError') {
        setScanError('The JavaScript bundle inspection timed out. Try again shortly.');
      } else {
        setScanError(error instanceof Error ? error.message : 'Unable to complete the frontend scan.');
      }
    } finally {
      window.clearTimeout(timeout);
      setIsScanning(false);
    }
  };

  useEffect(() => {
    if (
      variant !== 'dashboard' ||
      previewMode ||
      !receiptVerified ||
      entitlementTier !== 'max' ||
      !report?.url ||
      secretScan ||
      autoScanAttempted.current
    ) return;

    autoScanAttempted.current = true;
    void handleRunSecretScan();
  }, [variant, previewMode, receiptVerified, entitlementTier, report?.url, secretScan]);

  if (verifyingReceipt) {
    return (
      <section className="content-card secret-section secret-section--loading" aria-busy="true">
        <div className="secret-loading-row">
          <Loader2 size={18} className="spin" />
          <span>Verifying your TesterScan Pro entitlement for {host}…</span>
        </div>
      </section>
    );
  }

  // Only Max includes the JavaScript scanner. A Pro receipt unlocks remediation, not scan access.
  if (!receiptVerified || entitlementTier !== 'max') {
    const plans = paywallConfig?.subscriptionPlans || {};
    const proPlan = plans.pro || { enabled: false, price: '1.00', currency: 'USD' };
    const maxPlan = plans.max || { enabled: false, price: '5.00', currency: 'USD' };
    const isProActive = receiptVerified && entitlementTier === 'pro';

    return (
      <section id="subscription-options" className={`content-card secret-section secret-section--locked${isProActive ? ' secret-section--pro-active' : ''}`} aria-labelledby="pro-secret-preview-title">
        <div className="secret-locked__grid">
          <div className="secret-locked__copy">
            <div className="remediation-card__eyebrow">
              <span className="section-kicker"><KeyRound size={12} /> TESTERSCAN {isProActive ? 'MAX UPGRADE' : 'PAID PLANS'}</span>
              <span className="remediation-host-tag">{host}</span>
            </div>
            <h2 id="pro-secret-preview-title">{isProActive ? 'Add Frontend API & Secret Scan with Max' : 'Choose the TesterScan plan for this domain'}</h2>
            <p className="secret-locked__lead">
              {isProActive
                ? 'Your Pro Remediation Pack is active. Max adds a passive review of this domain’s public JavaScript bundles.'
                : 'Both plans include monthly access for this report’s domain. Choose the practical fixes you need, or add the frontend scan.'}
            </p>

            <div className="secret-locked__feature-box">
              <b>{isProActive ? 'Max · Frontend scan' : 'Max · Frontend API & Secret Scan'}</b>
              <p>
                TesterScan checks public, same-origin JavaScript bundles for API routes, client settings, and recognizable key or token patterns. Evidence is masked and grouped by risk; this is a passive scan, not an exploit test.
              </p>
            </div>

            <ul className="secret-benefits-grid" aria-label="TesterScan Max scan capabilities">
              {PRO_BENEFITS.map((benefit) => (
                <li key={benefit}>
                  <span className="remediation-perks__check"><Check size={11} /></span>
                  <span>{benefit}</span>
                </li>
              ))}
            </ul>

            <div className="secret-locked__bundle">
              <div className="secret-locked__bundle-eyebrow">
                <span className="section-kicker"><Sparkles size={12} /> INCLUDED IN PRO AND MAX · REMEDIATION PACK</span>
              </div>
              <p className="secret-locked__bundle-copy">Findings-specific configuration examples for this report:</p>

              <div className="remediation-platforms" aria-label="Included server platforms">
                <span>Cloudflare</span>
                <span>Apache / WordPress</span>
                <span>Nginx</span>
                <span>Vercel</span>
                <span>Netlify</span>
              </div>
              <p className="secret-locked__bundle-copy secret-locked__bundle-copy--details">Every paid plan also includes:</p>
              <ul className="secret-benefits-grid secret-locked__bundle-benefits" aria-label="Instant Remediation Pack features">
                <li><span className="remediation-perks__check"><Check size={11} /></span><span>Findings-specific configs for all five platforms</span></li>
                <li><span className="remediation-perks__check"><Check size={11} /></span><span>CAA DNS suggestions and CSP guidance</span></li>
                <li><span className="remediation-perks__check"><Check size={11} /></span><span>Downloadable Markdown report and copy-ready AI fix prompt</span></li>
                <li><span className="remediation-perks__check"><Check size={11} /></span><span>Max adds API inventory, masked findings, scan coverage, and limitations to those outputs</span></li>
              </ul>
            </div>

            <p className="secret-locked__clarification">
              <Info size={14} />
              <span>
                Public API endpoints and publishable client keys are not automatically vulnerabilities. Review recommendations before applying them; TesterScan does not change your site.
              </span>
            </p>
          </div>

          <div className="secret-plan-options" aria-label="Monthly plans">
            {!isProActive && <article className={`secret-plan-option${requestedTier === 'pro' ? ' is-selected' : ''}`}>
              <div className="secret-plan-option__head"><div><span>PRO · REMEDIATION</span>{christmasOffer ? <ChristmasPrice original="₱58" /> : <strong>$1 <small>USD / month</small></strong>}</div>{receiptVerified && <BadgeCheck size={17} />}</div>
              <p>Five platform configs, CAA/CSP guidance, Markdown report, and AI fix prompt.</p>
              <button
                type="button"
                className="button button--secondary remediation-pay-btn"
                onClick={() => onStartCheckout?.('pro')}
                disabled={isProcessingPay || !proPlan.enabled}
              >
                {isProcessingPay && requestedTier === 'pro' ? <><Loader2 size={15} className="spin" /> {statusNote || 'Opening checkout…'}</> : <>Choose Pro <ArrowUpRight size={15} /></>}
              </button>
              {!proPlan.enabled && <small className="secret-plan-option__setup">{describePlanUnavailable(proPlan, 'Pro', paywallConfig?.mode)}</small>}
            </article>}

            <article className={`secret-plan-option secret-plan-option--max${requestedTier === 'max' ? ' is-selected' : ''}`}>
              <div className="secret-plan-option__head"><div><span>MAX · PRO + FRONTEND SCAN</span>{christmasOffer ? <ChristmasPrice original="₱290" /> : <strong>₱290 <small>~$5 USD · 30 days</small></strong>}</div><Sparkles size={17} /></div>
              <p>Everything in Pro, plus the public JavaScript API and secret scan.</p>
              <button
                type="button"
                className="button button--primary remediation-pay-btn"
                onClick={() => onStartCheckout?.('max')}
                disabled={isProcessingPay}
              >
                {isProcessingPay && requestedTier === 'max' ? <><Loader2 size={15} className="spin" /> {statusNote || 'Opening checkout…'}</> : <>Upgrade to Max <ArrowUpRight size={15} /></>}
              </button>
            </article>

            <small className="secret-plan-options__note">{christmasOffer ? '100% Christmas Discount · No payment required' : '30-day access · GCash, Maya & QR Ph instant verification'}</small>

            {payError && (
              <div className="form-error remediation-error" role="alert">
                <AlertCircle size={15} />
                <span>{payError}</span>
              </div>
            )}
          </div>
        </div>
      </section>
    );
  }

  const summary = secretScan?.summary || {};
  const apiBases = secretScan?.apiInventory?.apiBases || [];
  const endpoints = secretScan?.apiInventory?.endpoints || [];
  const findings = secretScan?.findings || [];
  const recommendations = secretScan?.recommendations || [];
  const coverage = secretScan?.coverage || {};

  if (variant === 'dashboard') {
    return <MaxScanDashboard
      report={report}
      isScanning={isScanning}
      scanError={scanError}
      onRunScan={handleRunSecretScan}
      previewMode={previewMode}
      promptPreview={promptPreview}
      promptCopied={promptCopied}
      onCopyPrompt={onCopyPrompt}
      onDownloadZip={onDownloadZip}
      isExportingZip={isExportingZip}
    />;
  }

  return (
    <section className="content-card secret-section secret-section--unlocked" aria-labelledby="client-secret-exposure-title">
      <div className="secret-header">
        <div>
          <div className="remediation-card__eyebrow">
            <span className="section-kicker"><BadgeCheck size={12} /> TESTERSCAN PRO · ACTIVE FOR {host.toUpperCase()}</span>
            {secretScan && <span className="secret-outcome-pill">{summary.statusLabel || 'Scan completed'}</span>}
          </div>
          <h2 id="client-secret-exposure-title">CLIENT-SIDE SECRET EXPOSURE</h2>
          <p>
            Frontend API &amp; Secret Exposure Detection — Inspect publicly accessible JavaScript files to discover exposed API endpoints, API configurations, hardcoded API keys, access tokens, and sensitive credentials embedded in frontend code.
          </p>
        </div>

        <div className="secret-header__actions">
          <button
            type="button"
            className="button button--primary"
            onClick={handleRunSecretScan}
            disabled={isScanning}
          >
            {isScanning ? (
              <><Loader2 size={15} className="spin" /> Inspecting public JS bundles…</>
            ) : secretScan ? (
              <><RefreshCw size={15} /> Re-run Pro Scan</>
            ) : (
              <><Play size={15} /> Run Frontend API &amp; Secret Scan</>
            )}
          </button>
        </div>
      </div>

      {scanError && (
        <div className="form-error secret-error" role="alert">
          <AlertCircle size={15} />
          <span>{scanError}</span>
        </div>
      )}

      {!secretScan && !isScanning && (
        <div className="secret-ready-box">
          <div className="secret-ready-box__copy">
            <b>Ready to inspect same-origin JavaScript bundles for {host}</b>
            <p>
              TesterScan will passively fetch the public HTML, discover same-origin <code>&lt;script&gt;</code> and <code>modulepreload</code> bundles within strict size and timeout limits, map exposed frontend API routes, and flag redacted secret patterns without executing target JavaScript.
            </p>
          </div>
          <ul className="secret-ready-box__pills">
            <li><Check size={12} /> Same-origin passive inspection</li>
            <li><Check size={12} /> Strict secret masking</li>
            <li><Check size={12} /> No active API probing</li>
          </ul>
        </div>
      )}

      {secretScan && (
        <>
          <div className="secret-metrics-grid" aria-label="Client-side secret scan metrics">
            <div className="secret-metric"><span>Total findings</span><b>{summary.totalFindings ?? 0}</b></div>
            <div className="secret-metric secret-metric--critical"><span>Critical</span><b>{summary.criticalCount ?? 0}</b></div>
            <div className="secret-metric secret-metric--high"><span>High-risk</span><b>{summary.highCount ?? 0}</b></div>
            <div className="secret-metric secret-metric--medium"><span>Medium-risk</span><b>{summary.mediumCount ?? 0}</b></div>
            <div className="secret-metric"><span>Info API endpoints</span><b>{summary.apiEndpointCount ?? 0}</b></div>
            <div className="secret-metric"><span>JS files inspected</span><b>{summary.jsFilesInspected ?? 0}</b></div>
            <div className="secret-metric"><span>Assets inspected</span><b>{summary.totalAssetsInspected ?? 0}</b></div>
            <div className="secret-metric"><span>Scan coverage</span><b>{summary.scanCoveragePercent ?? 0}%</b></div>
            <div className="secret-metric secret-metric--status"><span>Status</span><b>{summary.statusLabel || 'Complete'}</b></div>
          </div>

          <div className="remediation-tabs secret-tabs" role="tablist" aria-label="Secret detection sections">
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'inventory'}
              className={`remediation-tab${activeTab === 'inventory' ? ' is-active' : ''}`}
              onClick={() => setActiveTab('inventory')}
            >
              A. API Endpoint Inventory ({endpoints.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'secrets'}
              className={`remediation-tab${activeTab === 'secrets' ? ' is-active' : ''}`}
              onClick={() => setActiveTab('secrets')}
            >
              B. API Key &amp; Credential Exposure ({findings.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'recommendations'}
              className={`remediation-tab${activeTab === 'recommendations' ? ' is-active' : ''}`}
              onClick={() => setActiveTab('recommendations')}
            >
              C. Security Recommendations ({recommendations.length})
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'coverage'}
              className={`remediation-tab${activeTab === 'coverage' ? ' is-active' : ''}`}
              onClick={() => setActiveTab('coverage')}
            >
              D. Scan Coverage &amp; Limitations
            </button>
          </div>

          {activeTab === 'inventory' && (
            <div className="secret-tab-panel" role="tabpanel">
              <div className="secret-info-banner">
                <Info size={15} />
                <span>
                  A publicly referenced API URL or endpoint in frontend code is <strong>informational</strong> and is <strong>not automatically a security vulnerability</strong>. Verify authentication, authorization, and rate limiting on your backend.
                </span>
              </div>

              {apiBases.length > 0 && (
                <div className="secret-subsection">
                  <h3>API Base URLs &amp; Configurations ({apiBases.length})</h3>
                  <div className="api-bases-list">
                    {apiBases.map((base, idx) => (
                      <div className="api-base-item" key={`${base.baseUrl}-${base.sourceFile}-${idx}`}>
                        <div className="api-base-item__main">
                          <span className="api-category-badge">{base.category}</span>
                          <code>{base.baseUrl}</code>
                        </div>
                        <div className="api-base-item__meta">
                          {base.configVariable && <span>Var: <code>{base.configVariable}</code></span>}
                          <span>Source: <code>{base.sourceFile}</code> (L{base.line})</span>
                          <span className="confidence-tag">Confidence: {base.confidence}</span>
                        </div>
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div className="secret-subsection">
                <h3>Discovered Frontend API Endpoints ({endpoints.length})</h3>
                {!endpoints.length ? (
                  <div className="secret-empty">
                    <Globe2 size={18} />
                    <p>No static API routes or HTTP client endpoints were extracted from the inspected public assets.</p>
                  </div>
                ) : (
                  <div className="assessment-table-wrap">
                    <table className="assessment-table secret-endpoints-table">
                      <thead>
                        <tr>
                          <th>Method</th>
                          <th>Endpoint Path</th>
                          <th>Base URL / Service</th>
                          <th>Category</th>
                          <th>Config Var</th>
                          <th>Source File</th>
                          <th>Confidence</th>
                        </tr>
                      </thead>
                      <tbody>
                        {endpoints.map((ep, idx) => (
                          <tr key={`${ep.path}-${ep.sourceFile}-${idx}`}>
                            <td><span className="http-method-pill">{ep.method || 'STATIC'}</span></td>
                            <td><code className="endpoint-code">{ep.path}</code></td>
                            <td><code className="endpoint-base">{ep.baseUrl}</code></td>
                            <td>{ep.category}</td>
                            <td>{ep.configVariable ? <code>{ep.configVariable}</code> : '—'}</td>
                            <td><code>{ep.sourceFile}</code> <small>L{ep.line}</small></td>
                            <td>{ep.confidence}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </div>
            </div>
          )}

          {activeTab === 'secrets' && (
            <div className="secret-tab-panel" role="tabpanel">
              {!findings.length ? (
                <div className="secret-empty secret-empty--clean">
                  <ShieldCheck size={20} />
                  <div>
                    <b>No potential secrets detected in inspected public bundles</b>
                    <p>
                      Automated static inspection did not match known secret key or credential patterns in the scanned files. This does not prove the site is 100% secure—credentials loaded dynamically, obfuscated, or hidden behind unknown formats may not be detected.
                    </p>
                  </div>
                </div>
              ) : (
                <div className="secret-findings-groups">
                  {[
                    { key: 'confirmed', items: groupedFindings.confirmed, label: classifyHeading('confirmed_secret') },
                    { key: 'sensitive', items: groupedFindings.sensitive, label: classifyHeading('sensitive_config') },
                    { key: 'informational', items: groupedFindings.informational, label: classifyHeading('informational') }
                  ].filter((g) => g.items.length > 0).map((group) => (
                    <div className="secret-finding-group" key={group.key}>
                      <h3 className="secret-group-title">{group.label} ({group.items.length})</h3>
                      <div className="finding-list">
                        {group.items.map((item) => (
                          <article className="finding-card secret-finding-card" key={item.id}>
                            <div className="finding-card__top">
                              <div>
                                <span className="finding-category">{item.provider} · Rule: {item.ruleId}</span>
                                <h4>{item.title}</h4>
                              </div>
                              <div className="secret-finding-badges">
                                <span className="confidence-tag">Confidence: {item.confidence}</span>
                                <span className={`severity-pill severity-pill--${String(item.severity || 'medium').toLowerCase()}`}>
                                  <i />{item.severity}
                                </span>
                              </div>
                            </div>
                            <p>{item.explanation}</p>
                            <div className="secret-evidence-grid">
                              <div>
                                <b>Affected File &amp; Location</b>
                                <code>{item.file} · Line ~{item.line} (Byte offset {item.offset})</code>
                              </div>
                              <div>
                                <b>Masked Evidence (Redacted)</b>
                                <code className="masked-secret-code">{item.maskedEvidence}</code>
                              </div>
                            </div>
                            <div className="finding-recommendation">
                              <span className="recommendation-check"><Check size={13} /></span>
                              <div>
                                <b>Recommended Remediation</b>
                                <span>{item.recommendation}</span>
                              </div>
                            </div>
                          </article>
                        ))}
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {activeTab === 'recommendations' && (
            <div className="secret-tab-panel" role="tabpanel">
              <div className="secret-rec-list">
                {recommendations.map((rec) => (
                  <article className="secret-rec-card" key={rec.id}>
                    <div className="secret-rec-card__head">
                      <span className={`severity-pill severity-pill--${String(rec.priority || 'informational').toLowerCase()}`}>
                        <i />{rec.priority}
                      </span>
                      <h3>{rec.title}</h3>
                    </div>
                    <p>{rec.detail}</p>
                  </article>
                ))}
              </div>
            </div>
          )}

          {activeTab === 'coverage' && (
            <div className="secret-tab-panel" role="tabpanel">
              <div className="coverage-grid">
                <div className="coverage-box">
                  <h3><FileCode2 size={15} /> Inspected Assets ({(coverage.inspectedFiles || []).length})</h3>
                  {!(coverage.inspectedFiles || []).length ? (
                    <p className="coverage-muted">No files inspected.</p>
                  ) : (
                    <ul className="coverage-list">
                      {(coverage.inspectedFiles || []).map((file, idx) => (
                        <li key={`${file.url}-${idx}`}>
                          <code>{file.path}</code>
                          <span>{file.scriptType} · {(file.bytes / 1024).toFixed(1)} KB · HTTP {file.status}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="coverage-box">
                  <h3><Code2 size={15} /> Excluded or Skipped Assets ({(coverage.skippedFiles || []).length})</h3>
                  {!(coverage.skippedFiles || []).length ? (
                    <p className="coverage-muted">No assets were skipped or blocked by resource bounds.</p>
                  ) : (
                    <ul className="coverage-list">
                      {(coverage.skippedFiles || []).map((file, idx) => (
                        <li key={`${file.url}-${idx}`}>
                          <code>{file.path || file.url}</code>
                          <span>{file.reason}</span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>
              </div>

              <div className="report-scope-note secret-limitations-note">
                <ShieldAlert size={16} />
                <div>
                  <b>Automated Scanner Coverage &amp; Limitations</b>
                  <ul>
                    {(coverage.limitations || []).map((lim, idx) => (
                      <li key={idx}>{lim}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}
        </>
      )}
    </section>
  );
}
