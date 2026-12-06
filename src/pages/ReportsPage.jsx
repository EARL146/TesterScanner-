import React from 'react';
import { ArrowDownToLine, ArrowRight, FileJson2, FileText, Globe2 } from 'lucide-react';
import { Link } from '../lib/router';
import { EmptyState, PageHeader } from '../components/AppShell';
import { downloadAssessment, formatDate, riskTone } from '../services/securityApi';

export default function ReportsPage({ reports }) {
  return <>
    <PageHeader eyebrow="WORKSPACE / REPORTS" title="Reports" description="Review or export the real observations from each completed assessment." />
    <section className="content-card reports-card"><div className="content-card__header"><div><span className="section-kicker">ASSESSMENT LIBRARY</span><h2>Saved reports</h2></div><span className="local-storage-tag"><FileJson2 size={14} /> JSON export</span></div>
      {!reports.length ? <EmptyState icon={FileText} image="/assets/testerscan-feature-05-guidance.webp" imageAlt="Engraved checklist and quill illustration" title="No reports to show" description="A report is created after an assessment completes. It will be saved in this browser." action={<Link className="button button--secondary" to="/dashboard">Start an assessment <ArrowRight size={15} /></Link>} /> : <div className="report-list">{reports.map((report) => <article className="report-row" key={report.id}><span className="report-row__icon"><FileText size={18} /></span><div className="report-row__main"><b>{report.host}</b><span><Globe2 size={13} /> {formatDate(report.assessedAt)} <i /> {report.summary?.issueCount ?? report.issues?.length ?? 0} observations</span></div><span className={`risk-badge risk-badge--${riskTone(report.risk)}`}><i />{report.risk || 'Reviewed'}</span><button className="icon-button" onClick={() => downloadAssessment(report)} aria-label={`Download ${report.host} report`} title="Download JSON report"><ArrowDownToLine size={16} /></button><Link className="table-open" to={`/reports/${report.id}`} aria-label={`View ${report.host} report`}><ArrowRight size={16} /></Link></article>)}</div>}
    </section>
  </>;
}
