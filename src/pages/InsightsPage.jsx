import React, { useMemo } from 'react';
import { AlertTriangle, ArrowRight, HelpCircle, ShieldCheck } from 'lucide-react';
import { Link } from '../lib/router';
import { EmptyState, PageHeader } from '../components/AppShell';

export default function InsightsPage({ reports }) {
  const insights = useMemo(() => {
    const counts = new Map();
    for (const report of reports) {
      for (const issue of report.issues || []) {
        const current = counts.get(issue.id) || { ...issue, count: 0 };
        current.count += 1;
        counts.set(issue.id, current);
      }
    }
    return [...counts.values()].sort((a, b) => b.count - a.count || a.title.localeCompare(b.title));
  }, [reports]);

  return <>
    <PageHeader eyebrow="WORKSPACE / SECURITY INSIGHTS" title="Security insights" description="Patterns found across the reports saved in this browser." />
    {!reports.length ? <section className="content-card"><EmptyState className="empty-state--insights" icon={HelpCircle} image="/assets/testerscan-feature-01-snapshot.webp" imageAlt="Engraved eye illustration" title="Insights need assessment data" description="Complete an authorized assessment first. TesterScan only summarizes observations from your real reports." action={<Link className="button button--secondary" to="/dashboard">Go to overview <ArrowRight size={15} /></Link>} /></section> : <>
      <section className="insight-summary"><span className="insight-summary__icon"><ShieldCheck size={19} /></span><div><span className="section-kicker">CURRENT LOCAL SNAPSHOT</span><h2>{reports.length} {reports.length === 1 ? 'report' : 'reports'} reviewed</h2><p>{insights.length ? `${insights.length} distinct configuration observations have been recorded.` : 'No configuration observations were recorded in these reports.'}</p></div></section>
      <section className="content-card insight-list"><div className="content-card__header"><div><span className="section-kicker">REPEATED OBSERVATIONS</span><h2>What appeared across your reports</h2></div><span className="local-storage-tag">Based on live results</span></div>
        {!insights.length ? <EmptyState icon={ShieldCheck} title="No observations recorded" description="Your reports did not record any of the configured checks as missing." /> : <div className="insight-items">{insights.map((issue) => <article className="insight-item" key={issue.id}><span className={`insight-item__icon insight-item__icon--${issue.severity === 'High' || issue.severity === 'Critical' ? 'critical' : issue.severity === 'Medium' ? 'warning' : 'info'}`}><AlertTriangle size={16} /></span><div><span className="insight-item__category">{issue.category}</span><h3>{issue.title}</h3><p>{issue.recommendation}</p></div><span className="insight-count">{issue.count}<small>{issue.count === 1 ? 'report' : 'reports'}</small></span></article>)}</div>}
      </section>
    </>}
  </>;
}
