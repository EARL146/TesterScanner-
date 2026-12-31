import Artwork from '../components/Artwork.jsx';
import React, { useEffect, useMemo } from 'react';
import { Activity, ArrowRight, Globe2, ShieldAlert, ShieldCheck } from 'lucide-react';
import { Link } from '../lib/router';
import PromoPreference from '../components/PromoPreference';
import NewYearGreeting from '../components/NewYearGreeting';
import AssessmentForm from '../components/AssessmentForm';
import { EmptyState } from '../components/AppShell';
import { formatDate, riskTone } from '../services/securityApi';

function StatCard({ icon: Icon, label, value, note, tone = '' }) {
  return <article className={`stat-card${tone ? ` stat-card--${tone}` : ''}`}><span className="stat-card__icon"><Icon size={17} /></span><span className="stat-card__label">{label}</span><b>{value}</b><small>{note}</small></article>;
}

function RecentAssessments({ reports }) {
  if (!reports.length) return <div className="dashboard-empty"><Artwork className="dashboard-empty__image" src="/assets/testerscan-feature-01-snapshot.webp" alt="" loading="lazy" /><EmptyState icon={Activity} title="No assessments yet" description="Your completed reports will appear here after your first authorized assessment." /></div>;
  return <div className="assessment-table-wrap"><table className="assessment-table"><thead><tr><th>Website</th><th>Assessed</th><th>Findings</th><th>Risk summary</th><th><span className="sr-only">Open report</span></th></tr></thead><tbody>
    {reports.slice(0, 5).map((report) => <tr key={report.id}><td><span className="table-domain"><span className="domain-icon"><Globe2 size={15} /></span><span><b>{report.host}</b><small>{report.url}</small></span></span></td><td>{formatDate(report.assessedAt)}</td><td>{report.summary?.issueCount ?? report.issues?.length ?? 0} observed</td><td><span className={`risk-badge risk-badge--${riskTone(report.risk)}`}><i />{report.risk || 'Reviewed'}</span></td><td><Link className="table-open" to={`/reports/${report.id}`} aria-label={`Open report for ${report.host}`}><ArrowRight size={16} /></Link></td></tr>)}
  </tbody></table></div>;
}

export default function DashboardPage({ reports, onAssess, isScanning, scanError, saved, user = null, domainsScannedCount = 0 }) {
  useEffect(() => {
    const focusAssessment = () => {
      document.getElementById('new-assessment')?.scrollIntoView({ behavior: 'smooth', block: 'center' });
      window.setTimeout(() => document.getElementById('target-url')?.focus({ preventScroll: true }), 160);
    };
    window.addEventListener('testerscan:focus-assessment', focusAssessment);
    return () => window.removeEventListener('testerscan:focus-assessment', focusAssessment);
  }, []);
  const uniqueSites = useMemo(() => new Set(reports.map((report) => report.host)).size, [reports]);
  const observedFindings = useMemo(() => reports.reduce((total, report) => total + (report.summary?.issueCount ?? report.issues?.length ?? 0), 0), [reports]);
  const totalRuns = user?.id ? Math.max(reports.length, Number(domainsScannedCount || 0)) : reports.length;
  const lastRun = reports[0]?.assessedAt ? formatDate(reports[0].assessedAt) : 'No completed assessment';

  return <>
    <NewYearGreeting />
    <section className="assessment-panel" id="new-assessment">
      <div className="assessment-panel__art" aria-hidden="true"><Artwork src="/assets/testerscan-dashboard-architecture.webp" alt="" /></div>
      <div className="assessment-panel__intro"><div><span className="section-kicker">NEW ASSESSMENT</span><h2>Check a website</h2><p>Review its public HTTPS, security headers, and DNS configuration.</p></div></div>
      <AssessmentForm onAssess={onAssess} isScanning={isScanning} error={scanError} saved={saved} />
    </section>

    <section className="stats-grid" aria-label="Assessment statistics">
      <StatCard icon={Activity} label="Assessments run" value={totalRuns} note={totalRuns ? (user?.id ? `${reports.length} saved to your account` : `${reports.length} saved in this browser`) : 'No reports saved yet'} />
      <StatCard icon={Globe2} label="Websites assessed" value={uniqueSites} note={uniqueSites ? 'Unique public domains' : 'No domains assessed yet'} tone="blue" />
      <StatCard icon={ShieldAlert} label="Observed findings" value={observedFindings} note={observedFindings ? 'Across saved reports' : 'No findings recorded yet'} tone="amber" />
      <StatCard icon={ShieldCheck} label="Latest assessment" value={reports.length ? 'Complete' : '—'} note={lastRun} tone="green" />
    </section>

    {user?.id && <PromoPreference key={user.id} user={user} />}
    <div className="dashboard-grid">
      <section className="content-card recent-card"><div className="content-card__header"><div><span className="section-kicker">RECENT ACTIVITY</span><h2>Recent assessments</h2></div><Link className="subtle-link" to="/history">View history <ArrowRight size={14} /></Link></div><RecentAssessments reports={reports} /></section>
      <aside className="content-card posture-card"><div className="content-card__header"><div><span className="section-kicker">ASSESSMENT SCOPE</span><h2>What this checks</h2></div><span className="posture-icon"><ShieldCheck size={17} /></span></div>
        <div className="scope-list"><div><span className="scope-list__icon"><Globe2 size={15} /></span><span><b>HTTPS & redirects</b><small>Connection and HTTP upgrade</small></span><span className="scope-list__check">Included</span></div><div><span className="scope-list__icon"><ShieldCheck size={15} /></span><span><b>Security headers</b><small>Six common response headers</small></span><span className="scope-list__check">Included</span></div><div><span className="scope-list__icon"><Activity size={15} /></span><span><b>Public DNS</b><small>A, AAAA, NS, MX, and CAA</small></span><span className="scope-list__check">Included</span></div></div>
        <div className="scope-card__disclaimer"><ShieldAlert size={15} /><span>This is a configuration snapshot, not a penetration test or guarantee that a site is secure.</span></div>
      </aside>
    </div>
  </>;
}
