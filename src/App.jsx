import React, { useEffect, useMemo, useState } from 'react';
import { useRouter } from './lib/router';
import { assessWebsite, findAssessment, readAssessments, removeAssessments, saveAssessment } from './services/securityApi';
import { AppShell } from './components/AppShell';
import IntroSplash from './components/IntroSplash';
import LandingPage from './pages/LandingPage';
import DashboardPage from './pages/DashboardPage';
import HistoryPage from './pages/HistoryPage';
import ReportsPage from './pages/ReportsPage';
import ReportDetailPage from './pages/ReportDetailPage';
import InsightsPage from './pages/InsightsPage';
import SettingsPage from './pages/SettingsPage';
import { Link } from './lib/router';
import { ArrowLeft } from 'lucide-react';

function NotFoundPage() {
  return <section className="content-card"><div className="not-found"><span className="section-kicker">404 · ROUTE NOT FOUND</span><h2>This page isn’t in your workspace.</h2><p>Return to the security overview to start or review an assessment.</p><Link className="button button--secondary" to="/dashboard"><ArrowLeft size={15} /> Back to overview</Link></div></section>;
}

export default function App() {
  const { path, navigate } = useRouter();
  const [showIntro, setShowIntro] = useState(() => {
    if (typeof window === 'undefined') return true;
    const params = new URLSearchParams(window.location.search);
    return !params.has('paypal_status') && !params.has('token');
  });
  const [reports, setReports] = useState(readAssessments);
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState('');
  const [saved, setSaved] = useState(true);

  useEffect(() => {
    const refresh = () => setReports(readAssessments());
    window.addEventListener('storage', refresh);
    return () => window.removeEventListener('storage', refresh);
  }, []);

  const currentReport = useMemo(() => {
    const id = path.startsWith('/reports/') ? decodeURIComponent(path.slice('/reports/'.length)) : '';
    if (!id) return null;
    return reports.find((item) => item.id === id) || findAssessment(id);
  }, [path, reports]);

  async function startAssessment(url) {
    setScanError('');
    setSaved(true);
    setIsScanning(true);
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 35_000);
    try {
      const report = await assessWebsite({ url, authorized: true, signal: controller.signal });
      const result = saveAssessment(report);
      setReports(result.history);
      setSaved(result.saved);
      navigate(`/reports/${report.id}`);
    } catch (error) {
      if (error?.name === 'AbortError') {
        setScanError('The assessment took too long to respond. Check your connection and try again.');
      } else if (error instanceof TypeError) {
        setScanError('The assessment service could not be reached. Check the connection and try again.');
      } else {
        setScanError(error?.message || 'The assessment could not be completed. Please try again.');
      }
    } finally {
      window.clearTimeout(timeout);
      setIsScanning(false);
    }
  }

  function clearHistory() {
    if (!window.confirm('Clear all TesterScan reports saved in this browser? This cannot be undone.')) return;
    removeAssessments();
    setReports([]);
    navigate('/history');
  }

  function openWorkspace(target = '') {
    if (target) {
      try {
        sessionStorage.setItem('testerscan.pendingTarget', target);
      } catch {
        // Continue to the workspace even when session storage is unavailable.
      }
    }
    navigate('/dashboard');
  }

  if (path === '/') {
    return (
      <>
        {showIntro && <IntroSplash onComplete={() => setShowIntro(false)} />}
        <LandingPage onStart={openWorkspace} />
      </>
    );
  }

  let page;
  if (path === '/dashboard') {
    page = <DashboardPage reports={reports} onAssess={startAssessment} isScanning={isScanning} scanError={scanError} saved={saved} />;
  } else if (path === '/history') {
    page = <HistoryPage reports={reports} />;
  } else if (path === '/reports') {
    page = <ReportsPage reports={reports} />;
  } else if (path.startsWith('/reports/')) {
    page = <ReportDetailPage report={currentReport} saved={saved} />;
  } else if (path === '/insights') {
    page = <InsightsPage reports={reports} />;
  } else if (path === '/settings') {
    page = <SettingsPage reportCount={reports.length} onClearHistory={clearHistory} />;
  } else {
    page = <NotFoundPage />;
  }

  return (
    <>
      {showIntro && <IntroSplash onComplete={() => setShowIntro(false)} />}
      <AppShell>{page}</AppShell>
    </>
  );
}
