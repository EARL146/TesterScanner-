import React, { useEffect, useMemo, useState } from 'react';
import { useRouter } from './lib/router';
import { christmasOffer, rememberChristmasPlan, selectedChristmasPlan } from './lib/christmas';
import {
  assessWebsite,
  clearLegacySharedHistory,
  clearPaidEntitlement,
  clearUserAssessments,
  fetchAuthSession,
  fetchQrOrderStatus,
  fetchUserAssessments,
  findAssessment,
  readAssessments,
  readPaidEntitlement,
  recordPageView,
  removeAssessments,
  saveAssessment,
  savePaidEntitlement,
  updateUserAssessment,
  writeAssessments
} from './services/securityApi';
import { AppShell } from './components/AppShell';
import IntroSplash from './components/IntroSplash';
import LandingPage from './pages/LandingPage';
import DashboardPage from './pages/DashboardPage';
import ChristmasAnnouncement, { resetAnnouncement } from './components/ChristmasAnnouncement';
import HistoryPage from './pages/HistoryPage';
import ReportsPage from './pages/ReportsPage';
import ReportDetailPage from './pages/ReportDetailPage';
import ProToolsPage from './pages/ProToolsPage';
import InsightsPage from './pages/InsightsPage';
import PlansPage from './pages/PlansPage';
import SettingsPage from './pages/SettingsPage';
import ContactPage from './pages/ContactPage';
import PublicContactPage from './pages/PublicContactPage';
import { AboutPage, OwnerPage, PortfolioPage } from './pages/PublicInfoPages';
import LoginPage from './pages/LoginPage';
import { Link } from './lib/router';
import { ArrowLeft } from 'lucide-react';

function NotFoundPage() {
  return <section className="content-card"><div className="not-found"><span className="section-kicker">404 · ROUTE NOT FOUND</span><h2>This page isn’t in your workspace.</h2><p>Return to the security overview to start or review an assessment.</p><Link className="button button--secondary" to="/dashboard"><ArrowLeft size={15} /> Back to overview</Link></div></section>;
}

export default function App() {
  const { path, navigate } = useRouter();
  const [showIntro, setShowIntro] = useState(() => {
    if (path !== '/') return false;
    return true;
  });
  const [reports, setReports] = useState([]);
  const [isScanning, setIsScanning] = useState(false);
  const [scanError, setScanError] = useState('');
  const [saved, setSaved] = useState(true);
  const [accountUser, setAccountUser] = useState(null);
  const [authResolved, setAuthResolved] = useState(false);
  const [userDomainsScanned, setUserDomainsScanned] = useState(0);
  const [paidEntitlement, setPaidEntitlement] = useState(readPaidEntitlement);

  const storageScope = accountUser?.id || 'guest';

  useEffect(() => {
    clearLegacySharedHistory();
  }, []);

  useEffect(() => {
    recordPageView(path).catch(() => {});
  }, [path]);

  const isPublicRoute =
    path === '/' ||
    path === '/login' ||
    path === '/contact' ||
    path === '/about' ||
    path === '/owner' ||
    path === '/portfolio';
  const isWorkspaceRoute = !isPublicRoute;

  useEffect(() => {
    if (path !== '/login') return;
    resetAnnouncement();
    setAccountUser(null);
    setAuthResolved(false);
    setReports([]);
    setUserDomainsScanned(0);
  }, [path]);

  useEffect(() => {
    if (!isWorkspaceRoute) return undefined;
    let active = true;
    function requireSignIn() {
      if (christmasOffer && path === '/plans' && !selectedChristmasPlan()) rememberChristmasPlan('plans');
      setUserDomainsScanned(0);
      setReports([]);
      navigate('/login', { replace: true });
    }
    fetchAuthSession()
      .then((session) => {
        if (!active) return;
        const nextUser = session.authenticated && session.user?.id
          ? { ...session.user, isAdmin: Boolean(session.isAdmin) }
          : null;
        setAccountUser(nextUser);
        setAuthResolved(true);
        if (!nextUser) return requireSignIn();
        if (selectedChristmasPlan() && path !== '/plans') navigate('/plans', { replace: true });
        setUserDomainsScanned(Math.max(0, Number(nextUser.domainsScannedCount || 0)));
        setReports(readAssessments(nextUser.id));
        fetchUserAssessments()
          .then((result) => {
            if (!active) return;
            setReports(result.assessments);
            setUserDomainsScanned(result.domainsScannedCount);
            writeAssessments(result.assessments, nextUser.id);
          })
          .catch(() => {
            // Keep this user's own scoped cache if offline.
          });
      })
      .catch(() => {
        if (!active) return;
        setAccountUser(null);
        setAuthResolved(true);
        requireSignIn();
      });
    return () => { active = false; };
  }, [isWorkspaceRoute, navigate]);

  useEffect(() => {
    if (!authResolved) return undefined;
    const scope = accountUser?.id || 'guest';
    const refresh = () => setReports(readAssessments(scope));
    window.addEventListener('storage', refresh);
    return () => window.removeEventListener('storage', refresh);
  }, [authResolved, accountUser?.id]);

  useEffect(() => {
    if (!isWorkspaceRoute || !paidEntitlement?.orderId) return undefined;
    let active = true;
    fetchQrOrderStatus(paidEntitlement.orderId, { orderToken: paidEntitlement.orderToken || '' })
      .then((result) => {
        if (!active) return;
        if (result.status === 'paid') {
          const updated = savePaidEntitlement({
            ...paidEntitlement,
            plan: result.plan || paidEntitlement.plan,
            referenceNo: result.referenceNo || paidEntitlement.referenceNo,
            planExpiresAt: result.planExpiresAt || paidEntitlement.planExpiresAt
          });
          if (updated) setPaidEntitlement(updated);
        } else if (result.status === 'expired') {
          clearPaidEntitlement();
          setPaidEntitlement(null);
        }
      })
      .catch(() => {
        // Keep current cached state when offline.
      });
    return () => { active = false; };
  }, [isWorkspaceRoute, paidEntitlement?.orderId]);

  const matchingPaidEntitlement = useMemo(() => {
    if (!paidEntitlement) return null;
    if (!accountUser?.email) return paidEntitlement;
    const userEmail = String(accountUser.email).trim().toLowerCase();
    const entitlementEmail = String(paidEntitlement.email || '').trim().toLowerCase();
    if (entitlementEmail && userEmail && entitlementEmail !== userEmail) return null;
    return paidEntitlement;
  }, [accountUser?.email, paidEntitlement]);

  const activePlan = useMemo(() => {
    const rank = { free: 0, pro: 1, max: 2 };
    const sessionPlan = accountUser?.plan === 'max' || accountUser?.plan === 'pro' ? accountUser.plan : 'free';
    const localPlan = matchingPaidEntitlement?.plan === 'max' || matchingPaidEntitlement?.plan === 'pro' ? matchingPaidEntitlement.plan : 'free';
    return (rank[sessionPlan] || 0) >= (rank[localPlan] || 0) ? sessionPlan : localPlan;
  }, [accountUser?.plan, matchingPaidEntitlement?.plan]);

  const activePlanMeta = useMemo(() => {
    if (activePlan === 'free') return null;
    if (accountUser?.plan === activePlan) {
      return {
        plan: activePlan,
        email: accountUser.email || matchingPaidEntitlement?.email || '',
        orderId: matchingPaidEntitlement?.orderId || null,
        orderToken: matchingPaidEntitlement?.orderToken || null,
        referenceNo: matchingPaidEntitlement?.referenceNo || null,
        planExpiresAt: accountUser.planExpiresAt || matchingPaidEntitlement?.planExpiresAt || null
      };
    }
    return matchingPaidEntitlement;
  }, [activePlan, accountUser, matchingPaidEntitlement]);

  function handlePlanUnlocked(unlockData) {
    if (unlockData.christmasUser) {
      const account = unlockData.christmasUser;
      setAccountUser(current => current?.id === account.id ? { ...current, ...account } : current);
      return;
    }
    const savedRecord = savePaidEntitlement(unlockData);
    if (savedRecord) setPaidEntitlement(savedRecord);
    fetchAuthSession()
      .then((session) => {
        if (session.authenticated) {
          setAccountUser({ ...session.user, isAdmin: Boolean(session.isAdmin) });
        }
      })
      .catch(() => {});
  }

  function handleSignedOut() {
    resetAnnouncement();
    rememberChristmasPlan('');
    const previousScope = accountUser?.id || 'guest';
    removeAssessments(previousScope);
    clearLegacySharedHistory();
    clearPaidEntitlement();
    setAccountUser(null);
    setAuthResolved(false);
    setReports([]);
    setUserDomainsScanned(0);
    setPaidEntitlement(null);
  }

  const currentReport = useMemo(() => {
    const id = path.startsWith('/reports/') ? decodeURIComponent(path.slice('/reports/'.length).split('/')[0]) : '';
    if (!id) return null;
    return reports.find((item) => item.id === id) || (authResolved ? findAssessment(id, storageScope) : null);
  }, [path, reports, authResolved, storageScope]);

  async function startAssessment(url) {
    setScanError('');
    setSaved(true);
    setIsScanning(true);
    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 35_000);
    try {
      const report = await assessWebsite({ url, authorized: true, signal: controller.signal });
      const result = saveAssessment(report, storageScope);
      setReports(result.history);
      setSaved(result.saved);
      if (accountUser?.id) {
        setUserDomainsScanned((count) => Math.max(count + 1, result.history.length));
      }
      navigate(`/reports/${report.id}`);
    } catch (error) {
      if (error?.status === 401) {
        handleSignedOut();
        navigate('/login', { replace: true });
        return;
      }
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

  function updateReport(updatedReport) {
    if (!updatedReport?.id) return;
    const result = saveAssessment(updatedReport, storageScope);
    setReports(result.history);
    setSaved(result.saved);
    if (accountUser?.id) {
      updateUserAssessment(updatedReport).catch(() => {});
    }
  }

  async function clearHistory() {
    const prompt = accountUser?.id
      ? 'Clear all saved assessments from your TesterScan account? This cannot be undone.'
      : 'Clear all TesterScan reports saved in this browser? This cannot be undone.';
    if (!window.confirm(prompt)) return;
    if (accountUser?.id) {
      try {
        await clearUserAssessments();
      } catch {
        // Still clear local scoped cache if offline.
      }
    }
    removeAssessments(storageScope);
    setReports([]);
    navigate('/history');
  }

  function openWorkspaceLogin(target = '') {
    if (target) {
      try {
        sessionStorage.setItem('testerscan.pendingTarget', target);
      } catch {
        // Continue to the workspace even when session storage is unavailable.
      }
    }
    setShowIntro(false);
    navigate('/login');
  }

  function selectLandingPlan(plan) {
    if (christmasOffer) rememberChristmasPlan(plan);
    setShowIntro(false);
    navigate('/login');
  }

  if (path === '/login') {
    return <LoginPage />;
  }

  if (path === '/contact') {
    return <PublicContactPage />;
  }

  if (path === '/about') {
    return <AboutPage />;
  }

  if (path === '/owner') {
    return <OwnerPage />;
  }

  if (path === '/portfolio') {
    return <PortfolioPage />;
  }

  if (path === '/') {
    return (
      <>
        {showIntro && <IntroSplash onComplete={() => setShowIntro(false)} />}
        <LandingPage onOpenWorkspace={openWorkspaceLogin} onSelectPlan={selectLandingPlan} metricsReady={!showIntro} />
      </>
    );
  }

  // Strict 100% authentication gate: no workspace page renders without a verified signed-in account.
  if (!authResolved || !accountUser?.id) {
    return (
      <main
        className="login-page login-page--reference"
        style={{ alignItems: 'center', justifyContent: 'center', textAlign: 'center' }}
        aria-busy="true"
      >
        <div style={{ display: 'grid', gap: '10px', placeItems: 'center', color: '#a1a8a5', fontSize: '13px' }}>
          <img src="/assets/logo-icon.svg" alt="" width="34" height="34" style={{ opacity: 0.9 }} />
          <span>{!authResolved ? 'Verifying your account session…' : 'Redirecting to sign in…'}</span>
        </div>
      </main>
    );
  }

  let page;
  if (path === '/dashboard') {
    page = (
      <DashboardPage
        reports={reports}
        onAssess={startAssessment}
        isScanning={isScanning}
        scanError={scanError}
        saved={saved}
        user={accountUser}
        domainsScannedCount={userDomainsScanned}
      />
    );
  } else if (path === '/history') {
    page = <HistoryPage reports={reports} user={accountUser} />;
  } else if (path === '/reports') {
    page = <ReportsPage reports={reports} />;
  } else if (path.startsWith('/reports/') && path.endsWith('/pro')) {
    page = (
      <ProToolsPage
        report={currentReport}
        saved={saved}
        onUpdateReport={updateReport}
        user={accountUser}
        activePlan={activePlan}
        activePlanMeta={activePlanMeta}
        onPlanUnlocked={handlePlanUnlocked}
      />
    );
  } else if (path.startsWith('/reports/')) {
    page = (
      <ReportDetailPage
        report={currentReport}
        saved={saved}
        onUpdateReport={updateReport}
        user={accountUser}
        activePlan={activePlan}
        activePlanMeta={activePlanMeta}
        onPlanUnlocked={handlePlanUnlocked}
      />
    );
  } else if (path === '/insights') {
    page = <InsightsPage reports={reports} />;
  } else if (path === '/plans') {
    page = (
      <PlansPage
        reports={reports}
        user={accountUser}
        activePlan={activePlan}
        activePlanMeta={activePlanMeta}
        onPlanUnlocked={handlePlanUnlocked}
      />
    );
  } else if (path === '/settings') {
    page = (
      <SettingsPage
        reportCount={reports.length}
        domainsScannedCount={userDomainsScanned}
        user={accountUser}
        onClearHistory={clearHistory}
      />
    );
  } else if (path === '/workspace/contact') {
    page = <ContactPage />;
  } else {
    page = <NotFoundPage />;
  }

  return (
    <>
      {showIntro && <IntroSplash onComplete={() => setShowIntro(false)} />}
      <AppShell user={accountUser} onSignedOut={handleSignedOut}>{page}</AppShell>
      {christmasOffer && path === '/dashboard' && accountUser?.id && activePlan !== 'max'
        && !showIntro && !isScanning && !selectedChristmasPlan() && (
          <ChristmasAnnouncement key={accountUser.id} userId={accountUser.id} plan={activePlan}
            onChoose={plan => {
              rememberChristmasPlan(plan);
              navigate('/plans');
            }} />
        )}
    </>
  );
}
