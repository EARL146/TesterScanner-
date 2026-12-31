import React, { useEffect, useState } from 'react';
import { ArrowRight, BadgeCheck, Check, Layers, QrCode, ShieldCheck, Sparkles } from 'lucide-react';
import { Link, useRouter } from '../lib/router';
import { formatDate } from '../services/securityApi';
import QrCheckoutModal from './QrCheckoutModal';
import { christmasOffer, rememberChristmasPlan, selectedChristmasPlan } from '../lib/christmas';
import { ChristmasLabel, ChristmasPrice } from './ChristmasOffer';

const FREE_FEATURES = [
  'HTTPS and HTTP redirect status',
  'Six common security response headers',
  'Public A, AAAA, NS, MX, and CAA records',
  'Report saved in this browser'
];

const PRO_FEATURES = [
  'Findings-specific configs for Cloudflare, Apache/WordPress, Nginx, Vercel, and Netlify',
  'CAA DNS suggestions and CSP guidance for this report',
  'Downloadable Markdown remediation report',
  'Copy-ready AI fix prompt'
];

const maxFeatures = () => [
  christmasOffer ? 'Includes full access to Pro' : 'Includes full access to the ₱58 ($1) Pro plan',
  'Passive inspection of public, same-origin JavaScript bundles',
  'API routes, client settings, and recognizable key or token patterns',
  'Masked evidence, risk levels, scan coverage, and recommended next steps'
];

function PlanFeatures({ items }) {
  return (
    <ul className="upgrade-plan__features">
      {items.map((item) => (
        <li key={item}><Check size={14} aria-hidden="true" /><span>{item}</span></li>
      ))}
    </ul>
  );
}

export default function UpgradePlans({
  reports = [],
  user = null,
  activePlan = 'free',
  activePlanMeta = null,
  onPlanUnlocked
}) {
  const { navigate } = useRouter();
  const [checkoutPlan, setCheckoutPlan] = useState('');
  const [justUnlocked, setJustUnlocked] = useState(null);

  const latestReport = reports[0] || null;
  const isProUnlocked = activePlan === 'pro' || activePlan === 'max';
  const isMaxUnlocked = activePlan === 'max';

  useEffect(() => {
    if (!user?.id) return;
    const plan = selectedChristmasPlan();
    if (!plan) return;
    rememberChristmasPlan('');
    if (plan === 'plans' || isMaxUnlocked || (isProUnlocked && plan === 'pro')) return;
    setCheckoutPlan(plan);
  }, [user?.id, isMaxUnlocked, isProUnlocked]);

  const focusAssessment = () => {
    navigate('/dashboard');
    window.setTimeout(() => window.dispatchEvent(new Event('testerscan:focus-assessment')), 100);
  };

  const handlePaid = (unlockData) => {
    setCheckoutPlan('');
    setJustUnlocked(unlockData);
    onPlanUnlocked?.(unlockData);
  };

  return (
    <>
      <section className="upgrade-plans" aria-labelledby="upgrade-plans-title">
        <div className="upgrade-plans__heading">
          <div>
            <span className="section-kicker"><Sparkles size={12} /> TESTERSCAN PLANS</span>
            <h2 id="upgrade-plans-title">Choose what fits your workflow</h2>
            <p>{christmasOffer
              ? 'Claim Pro or Max for ₱0. Your 30-day pass starts on activation and keeps the same expiry if you upgrade.'
              : 'Start with a free configuration snapshot, then unlock report-specific server fixes or add a passive frontend JavaScript scan via instant QR Ph / GCash / Maya checkout.'}</p>
          </div>
          {christmasOffer
            ? <ChristmasLabel />
            : <span className="upgrade-plans__billing-note"><QrCode size={12} aria-hidden="true" /> 30-day access · GCash, Maya &amp; QR Ph</span>}
        </div>

        {(isProUnlocked || justUnlocked) && (
          <div className="upgrade-plans__active-banner" role="status">
            <div className="upgrade-plans__active-copy">
              <BadgeCheck size={18} aria-hidden="true" />
              <div>
                <b>TesterScan {activePlan === 'max' ? 'Max' : 'Pro'} is active</b>
                <span>
                  {activePlanMeta?.planExpiresAt
                    ? `Unlocked until ${formatDate(activePlanMeta.planExpiresAt)}`
                    : 'Your 30-day access is unlocked.'}
                  {activePlanMeta?.referenceNo ? ` · Ref. ${activePlanMeta.referenceNo}` : ''}
                </span>
              </div>
            </div>
            {latestReport ? (
              <Link className="button button--primary button--small" to={`/reports/${encodeURIComponent(latestReport.id)}/pro`}>
                Open {activePlan === 'max' ? 'Max' : 'Pro'} tools <ArrowRight size={14} />
              </Link>
            ) : (
              <button type="button" className="button button--primary button--small" onClick={focusAssessment}>
                Assess a website <ArrowRight size={14} />
              </button>
            )}
          </div>
        )}

        <div className="upgrade-plan-grid">
          <article className="upgrade-plan-card">
            <div className="upgrade-plan-card__topline">
              <span className="upgrade-plan-card__icon"><ShieldCheck size={19} /></span>
              <span className="upgrade-plan-card__label">START HERE</span>
            </div>
            <h3>Free</h3>
            <p className="upgrade-plan-card__description">A clear first look at a public website’s configuration.</p>
            <div className="upgrade-plan-card__price"><strong>₱0</strong><span>$0 · forever</span></div>
            <button type="button" className="upgrade-plan-card__button upgrade-plan-card__button--quiet" onClick={focusAssessment}>
              Use TesterScan for free <ArrowRight size={15} />
            </button>
            <div className="upgrade-plan-card__divider" />
            <span className="upgrade-plan-card__includes">INCLUDED</span>
            <PlanFeatures items={FREE_FEATURES} />
          </article>

          <article className="upgrade-plan-card upgrade-plan-card--pro">
            <div className="upgrade-plan-card__topline">
              <span className="upgrade-plan-card__icon"><Sparkles size={19} /></span>
              <span className="upgrade-plan-card__label">{isProUnlocked ? 'ACTIVE' : '30-DAY PASS'}</span>
            </div>
            <h3>Pro</h3>
            <p className="upgrade-plan-card__description">Ready-to-review server and CDN fixes, tailored to a saved report.</p>
            <div className="upgrade-plan-card__price">{christmasOffer
              ? <ChristmasPrice original="₱58" />
              : <><strong>₱58</strong><span>~$1 USD · 30 days</span></>}</div>
            {isProUnlocked ? (
              <button
                type="button"
                className="upgrade-plan-card__button upgrade-plan-card__button--quiet"
                onClick={() => latestReport ? navigate(`/reports/${encodeURIComponent(latestReport.id)}/pro`) : focusAssessment()}
              >
                <BadgeCheck size={15} /> {isMaxUnlocked ? 'Included in Max' : 'Open Pro tools'}
              </button>
            ) : (
              <button
                type="button"
                className="upgrade-plan-card__button"
                onClick={() => setCheckoutPlan('pro')}
              >
                {christmasOffer ? 'Get Pro free' : 'Upgrade to Pro'} <ArrowRight size={15} />
              </button>
            )}
            {!christmasOffer && <p className="upgrade-plan-card__action-note">Pay via GCash, Maya, or QR Ph · Unlocks automatically in seconds.</p>}
            <div className="upgrade-plan-card__divider" />
            <span className="upgrade-plan-card__includes">PRO · REMEDIATION PACK</span>
            <PlanFeatures items={PRO_FEATURES} />
            {!christmasOffer && <p className="upgrade-plan-card__return-note">No recurring auto-charge. Confirmation receipt emailed from noreply@testerscan.me.</p>}
          </article>

          <article className="upgrade-plan-card upgrade-plan-card--max">
            <div className="upgrade-plan-card__topline">
              <span className="upgrade-plan-card__icon"><Layers size={19} /></span>
              <span className="upgrade-plan-card__label upgrade-plan-card__label--recommended">RECOMMENDED</span>
            </div>
            <h3>Max</h3>
            <p className="upgrade-plan-card__description">Everything in Pro, plus a passive scan of public frontend JavaScript.</p>
            <div className="upgrade-plan-card__price">{christmasOffer
              ? <ChristmasPrice original="₱290" />
              : <><strong>₱290</strong><span>~$5 USD · 30 days</span></>}</div>
            {isMaxUnlocked ? (
              <button
                type="button"
                className="upgrade-plan-card__button upgrade-plan-card__button--quiet"
                onClick={() => latestReport ? navigate(`/reports/${encodeURIComponent(latestReport.id)}/pro`) : focusAssessment()}
              >
                <BadgeCheck size={15} /> Open Max tools
              </button>
            ) : (
              <button
                type="button"
                className="upgrade-plan-card__button"
                onClick={() => setCheckoutPlan('max')}
              >
                {christmasOffer ? 'Get Max free' : activePlan === 'pro' ? 'Upgrade to Max' : 'Start Max'} <ArrowRight size={15} />
              </button>
            )}
            {!christmasOffer && <p className="upgrade-plan-card__action-note">Pay via GCash, Maya, or QR Ph · Instant 30-day Max access.</p>}
            <div className="upgrade-plan-card__divider" />
            <span className="upgrade-plan-card__includes">MAX · FULL BUNDLE</span>
            <PlanFeatures items={maxFeatures()} />
          </article>
        </div>
      </section>

      <QrCheckoutModal
        user={user}
        open={Boolean(checkoutPlan)}
        plan={checkoutPlan || 'pro'}
        userEmail={user?.email || activePlanMeta?.email || ''}
        onClose={() => setCheckoutPlan('')}
        onPaid={handlePaid}
      />
    </>
  );
}
