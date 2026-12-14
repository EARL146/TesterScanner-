import React from 'react';
import { ArrowRight, Clock3, FileText, Globe2, Radar } from 'lucide-react';
import { Link } from '../lib/router';
import { EmptyState, PageHeader } from '../components/AppShell';
import { formatDate, riskTone } from '../services/securityApi';

export default function HistoryPage({ reports, user = null }) {
  const isSignedIn = Boolean(user?.id);
  return <>
    <PageHeader eyebrow="WORKSPACE / HISTORY" title="Scan history" description={isSignedIn ? 'Completed assessments saved privately to your account.' : 'Completed assessments saved in this browser.'} action={<Link className="button button--primary" to="/dashboard">New assessment <Radar size={15} /></Link>} />
    <section className="content-card history-card">
      <div className="content-card__header"><div><span className="section-kicker">{isSignedIn ? 'ACCOUNT REPORTS' : 'LOCAL REPORTS'}</span><h2>{reports.length} {reports.length === 1 ? 'assessment' : 'assessments'}</h2></div><span className="local-storage-tag"><Clock3 size={14} /> {isSignedIn ? 'Private to your account' : 'Stored on this device'}</span></div>
      {!reports.length ? <EmptyState icon={FileText} image="/assets/testerscan-feature-06-privacy.webp" imageAlt="Engraved hourglass and vault illustration" title="Your history is ready" description="Once you complete an authorized assessment, its report will be listed here." action={<Link className="button button--secondary" to="/dashboard">Assess a website <ArrowRight size={15} /></Link>} /> : <div className="assessment-table-wrap"><table className="assessment-table"><thead><tr><th>Website</th><th>Assessment date</th><th>Findings</th><th>Risk summary</th><th><span className="sr-only">Open report</span></th></tr></thead><tbody>{reports.map((report) => <tr key={report.id}><td><span className="table-domain"><span className="domain-icon"><Globe2 size={15} /></span><span><b>{report.host}</b><small>{report.url}</small></span></span></td><td>{formatDate(report.assessedAt)}</td><td>{report.summary?.issueCount ?? report.issues?.length ?? 0} observed</td><td><span className={`risk-badge risk-badge--${riskTone(report.risk)}`}><i />{report.risk || 'Reviewed'}</span></td><td><Link className="table-open" to={`/reports/${report.id}`} aria-label={`Open report for ${report.host}`}><ArrowRight size={16} /></Link></td></tr>)}</tbody></table></div>}
    </section>
    <div className="privacy-inline"><span className="privacy-inline__icon"><Globe2 size={16} /></span><p>{isSignedIn ? <><b>Private to your account.</b> Assessments you run are isolated to your signed-in account and are never visible to other users.</> : <><b>Only this browser has this history.</b> Reports are kept in local browser storage and are not synchronized to an account.</>}</p></div>
  </>;
}
