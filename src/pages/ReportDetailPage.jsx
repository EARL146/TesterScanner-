import React from 'react';
import {
  ArrowLeft, ArrowDownToLine, Check, Clock3, ExternalLink, FileDown, Globe2, LockKeyhole,
  Printer, ShieldAlert, ShieldCheck, Waypoints
} from 'lucide-react';
import { Link } from '../lib/router';
import { EmptyState, PageHeader } from '../components/AppShell';
import RemediationPackCard from '../components/RemediationPackCard';
import { downloadAssessment, formatDate, riskTone, safeExternalUrl } from '../services/securityApi';

const headerNames = {
  'strict-transport-security': 'Strict-Transport-Security',
  'content-security-policy': 'Content-Security-Policy',
  'x-content-type-options': 'X-Content-Type-Options',
  'x-frame-options': 'X-Frame-Options',
  'referrer-policy': 'Referrer-Policy',
  'permissions-policy': 'Permissions-Policy'
};

function InfoRow({ label, value, hint }) {
  return <div className="detail-row"><span>{label}</span><b>{value}</b>{hint && <small>{hint}</small>}</div>;
}

function DnsBlock({ title, records }) {
  return <div className="dns-block"><span>{title}</span>{records?.length ? <div className="dns-values">{records.map((record, index) => <code key={`${record}-${index}`}>{record}</code>)}</div> : <small>No record returned</small>}</div>;
}

export default function ReportDetailPage({ report, saved = true }) {
  if (!report) return <section className="content-card report-not-found"><EmptyState icon={FileDown} title="Report not found in this browser" description="This report may have been cleared or saved in another browser. Assessment history stays local to the device where it was created." action={<Link className="button button--secondary" to="/history"><ArrowLeft size={15} /> Back to history</Link>} /></section>;

  const headers = report.http?.headers || [];
  const httpsOkay = Boolean(report.tls?.status === 'verified' || report.http?.httpsAvailable);
  const reportRiskTone = riskTone(report.risk);

  return <>
    <PageHeader eyebrow="REPORT / ASSESSMENT DETAIL" title="Assessment report" description={`${report.host} · ${formatDate(report.assessedAt)}`} action={<div className="report-actions"><button className="button button--secondary" onClick={() => downloadAssessment(report)}><ArrowDownToLine size={15} /> Download JSON</button><button className="icon-button print-button" onClick={() => window.print()} aria-label="Print report"><Printer size={16} /></button></div>} />

    <section className="report-summary-card">
      <div className="report-summary-card__main"><span className="report-summary-card__icon"><ShieldCheck size={21} /></span><div><span className="section-kicker">CONFIGURATION SNAPSHOT</span><h2>{report.host}</h2><a href={safeExternalUrl(report.url)} target="_blank" rel="noopener noreferrer">{report.url} <ExternalLink size={12} className="external-arrow" /></a></div></div>
      <div className="report-summary-card__risk"><span className="section-kicker">RISK SUMMARY</span><span className={`risk-badge risk-badge--${reportRiskTone}`}><i />{report.risk || 'Reviewed'}</span><small>{report.summary?.issueCount ?? report.issues?.length ?? 0} observations recorded</small></div>
      <div className="report-summary-card__metrics"><div><span>HTTPS</span><b className={httpsOkay ? 'value-good' : 'value-bad'}>{httpsOkay ? 'Verified' : 'Unavailable'}</b></div><div><span>HTTP upgrade</span><b className={report.http?.httpRedirectsToHttps ? 'value-good' : 'value-neutral'}>{report.http?.httpRedirectsToHttps ? 'Observed' : 'Not observed'}</b></div><div><span>Response</span><b>{report.http?.responseTimeMs != null ? `${report.http.responseTimeMs} ms` : 'Unavailable'}</b></div></div>
    </section>

    <div className="report-grid">
      <section className="content-card detail-card"><div className="content-card__header"><div><span className="section-kicker">TRANSPORT SECURITY</span><h2>HTTPS & certificate</h2></div><span className={`detail-status-icon${httpsOkay ? ' is-good' : ' is-bad'}`}>{httpsOkay ? <LockKeyhole size={17} /> : <ShieldAlert size={17} />}</span></div>
        <div className="detail-row"><span>Trusted HTTPS connection</span><b className={httpsOkay ? 'value-good' : 'value-bad'}>{httpsOkay ? 'Established' : 'Not established'}</b><small>{report.tls?.note || 'HTTPS availability is based on the live homepage request.'}</small></div>
        <div className="detail-row"><span>HTTPS response</span><b>{report.http?.status ? `${report.http.status}${report.http.statusText ? ` · ${report.http.statusText}` : ''}` : 'No response'}</b><small>{report.http?.finalUrl || 'No final URL recorded'}</small></div>
        <div className="detail-row"><span>HTTP to HTTPS</span><b className={report.http?.httpRedirectsToHttps ? 'value-good' : 'value-neutral'}>{report.http?.httpRedirectsToHttps ? 'Redirect observed' : 'Redirect not observed'}</b><small>{report.http?.httpFinalUrl || 'The HTTP endpoint did not return a final response.'}</small></div>
        <div className="detail-limit"><Clock3 size={14} /><span>Certificate expiry, cipher suites, and negotiated TLS version are not exposed by this safe HTTP probe.</span></div>
      </section>

      <section className="content-card detail-card"><div className="content-card__header"><div><span className="section-kicker">DOMAIN & DNS</span><h2>Public DNS records</h2></div><span className="detail-status-icon"><Waypoints size={17} /></span></div>
        <div className="dns-grid"><DnsBlock title="A" records={report.dns?.a} /><DnsBlock title="AAAA" records={report.dns?.aaaa} /><DnsBlock title="NS" records={report.dns?.ns} /><DnsBlock title="MX" records={report.dns?.mx} /><DnsBlock title="CAA" records={report.dns?.caa} /></div>
      </section>
    </div>

    <section className="content-card headers-card"><div className="content-card__header"><div><span className="section-kicker">LIVE RESPONSE EVIDENCE</span><h2>HTTP security headers</h2></div><span className="local-storage-tag">HTTPS homepage response</span></div>
      <div className="headers-list">{headers.map((header) => <article className="header-row" key={header.name}><span className="header-row__name">{headerNames[header.name] || header.name}</span><span className={`header-row__status${header.value ? ' is-present' : ' is-missing'}`}>{header.value ? <><Check size={13} /> Present</> : <><span className="missing-mark">—</span> Not observed</>}</span><code className="header-row__value">{header.value || 'No value returned in the HTTPS response.'}</code></article>)}</div>
    </section>

    <section className="findings-section"><div className="findings-heading"><div><span className="section-kicker">ASSESSMENT FINDINGS</span><h2>{report.issues?.length || 0} observations</h2><p>Each item below describes a specific response or DNS observation, not a confirmed vulnerability.</p></div><span className="findings-heading__scope"><ShieldCheck size={15} /> Evidence-based</span></div>
      {!report.issues?.length ? <div className="content-card"><EmptyState icon={ShieldCheck} title="No configured checks were recorded as missing" description="This is a limited configuration snapshot. It does not prove the website is free of security issues." /></div> : <div className="finding-list">{report.issues.map((issue) => <article className="finding-card" key={issue.id}><div className="finding-card__top"><div><span className="finding-category">{issue.category}</span><h3>{issue.title}</h3></div><span className={`severity-pill severity-pill--${issue.severity.toLowerCase()}`}><i />{issue.severity}</span></div><p>{issue.explanation}</p><div className="finding-evidence"><b>Observed evidence</b><span>{issue.evidence}</span></div><div className="finding-recommendation"><span className="recommendation-check"><Check size={13} /></span><div><b>Recommended next step</b><span>{issue.recommendation}</span></div></div></article>)}</div>}
    </section>

    <RemediationPackCard report={report} />

    {!saved && <div className="report-save-warning"><ShieldAlert size={15} /><span>This report could not be saved in this browser. Download the JSON report to keep a copy.</span></div>}
    <div className="report-scope-note"><ShieldAlert size={16} /><div><b>Scope and limitations</b><p>{report.scope || 'This read-only assessment covers the homepage HTTP response and public DNS records only. It is not a penetration test, vulnerability audit, or guarantee of security.'}</p></div></div>
  </>;
}
