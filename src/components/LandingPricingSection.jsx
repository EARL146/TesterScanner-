import React from 'react';
import { Check } from 'lucide-react';
import { christmasOffer } from '../lib/christmas';
import { ChristmasLabel, ChristmasPrice } from './ChristmasOffer';

const PLANS = [
  {
    id: 'free',
    name: 'Free',
    cta: 'Start free',
    featured: false
  },
  {
    id: 'pro',
    name: 'Pro',
    cta: 'Start Pro',
    featured: false
  },
  {
    id: 'max',
    name: 'Max',
    badge: 'POPULAR',
    cta: 'Start Max',
    featured: true
  }
];

const ROWS = [
  {
    id: 'price',
    label: 'Price',
    type: 'price',
    values: {
      free: { amount: '$0', suffix: ', forever' },
      pro: { amount: '$1', suffix: ' / month' },
      max: { amount: '$5', suffix: ' / month' }
    }
  },
  {
    id: 'best-for',
    label: 'Best for',
    type: 'text',
    values: {
      free: 'First-look public checks on your domain',
      pro: 'Shipping server and CDN fixes faster',
      max: 'Full remediation + frontend bundle audit'
    }
  },
  {
    id: 'snapshot',
    label: 'Public security snapshot',
    hint: 'HTTPS redirect path, 6 core headers & public DNS records',
    type: 'bool',
    values: { free: true, pro: true, max: true }
  },
  {
    id: 'history',
    label: 'Private history & JSON export',
    hint: 'Saved locally in your browser with one-click export',
    type: 'bool',
    values: { free: true, pro: true, max: true }
  },
  {
    id: 'configs',
    label: 'Platform remediation configs',
    hint: 'Cloudflare, Apache / WordPress, Nginx, Vercel & Netlify',
    type: 'bool',
    values: { free: false, pro: true, max: true }
  },
  {
    id: 'guidance-pack',
    label: 'CAA DNS, CSP & AI fix pack',
    hint: 'Tailored guidance, Markdown report & copy-ready fix prompt',
    type: 'bool',
    values: { free: false, pro: true, max: true }
  },
  {
    id: 'frontend-scan',
    label: 'Frontend JS & key exposure scan',
    hint: 'Passive same-origin bundle check, API routes & masked evidence',
    type: 'bool',
    values: { free: false, pro: false, max: true }
  },
  {
    id: 'billing',
    label: 'Billing & scope',
    type: 'text',
    values: {
      free: 'Unlimited checks · No card',
      pro: 'Per domain · monthly access',
      max: 'Per domain · monthly access'
    }
  }
];

function renderCell(row, planId) {
  const value = row.values[planId];

  if (row.type === 'price') {
    return (
      <span className="pricing-matrix__price">
        {christmasOffer && planId !== 'free'
          ? <ChristmasPrice original={value.amount} currency="$" />
          : <><strong>{value.amount}</strong><span>{value.suffix}</span></>}
      </span>
    );
  }

  if (row.type === 'bool') {
    return value ? (
      <span className="pricing-matrix__check" aria-label="Included">
        <Check size={15} strokeWidth={2.2} aria-hidden="true" />
      </span>
    ) : (
      <span className="pricing-matrix__dash" aria-label="Not included">—</span>
    );
  }

  return <span className="pricing-matrix__text">{value}</span>;
}

export default function LandingPricingSection({ onSelectPlan }) {
  return (
    <section className="pricing-section section-wrap section-block" id="pricing" aria-labelledby="landing-pricing-title">
      <div className="section-heading">
        {christmasOffer ? <ChristmasLabel /> : <span className="section-kicker">Transparent plans</span>}
        <h2 id="landing-pricing-title">Clear plans, <span>scale per domain.</span></h2>
        <p>{christmasOffer
          ? 'Sign in to claim Pro or Max free for 30 days. No payment or automatic renewal.'
          : 'Start with a free public security snapshot. Upgrade per domain only when you want findings-specific server configs or a passive frontend JavaScript scan.'}</p>
      </div>

      <div className="pricing-matrix-shell">
        <div className="pricing-matrix-mobile-hint" aria-hidden="true">
          <span>Swipe to compare plans</span>
          <span>→</span>
        </div>

        <div className="pricing-matrix-scroll" role="region" aria-label="TesterScan plan comparison">
          <table className="pricing-matrix">
            <colgroup>
              <col className="pricing-matrix__col-feature" />
              {PLANS.map((plan) => (
                <col
                  key={plan.id}
                  className={`pricing-matrix__col-plan${plan.featured ? ' is-featured' : ''}`}
                />
              ))}
            </colgroup>

            <thead>
              <tr>
                <th scope="col" className="pricing-matrix__corner">
                  <span className="sr-only">Feature</span>
                </th>
                {PLANS.map((plan) => (
                  <th
                    key={plan.id}
                    scope="col"
                    className={`pricing-matrix__plan-head${plan.featured ? ' is-featured' : ''}`}
                  >
                    <span className="pricing-matrix__plan-title">
                      <span>{plan.name}</span>
                      {plan.badge && <span className="pricing-matrix__badge">{plan.badge}</span>}
                    </span>
                  </th>
                ))}
              </tr>
            </thead>

            <tbody>
              {ROWS.map((row) => (
                <tr key={row.id} className={row.type === 'price' ? 'pricing-matrix__row--price' : undefined}>
                  <th scope="row" className="pricing-matrix__row-label">
                    <span className="pricing-matrix__label-main">{row.label}</span>
                    {row.hint && <span className="pricing-matrix__label-hint">{row.hint}</span>}
                  </th>
                  {PLANS.map((plan) => (
                    <td
                      key={plan.id}
                      className={`pricing-matrix__cell${plan.featured ? ' is-featured' : ''}`}
                    >
                      {renderCell(row, plan.id)}
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>

            <tfoot>
              <tr>
                <th scope="row" className="pricing-matrix__foot-label">
                  <span>USD · Monthly per domain</span>
                </th>
                {PLANS.map((plan) => (
                  <td
                    key={plan.id}
                    className={`pricing-matrix__cta-cell${plan.featured ? ' is-featured' : ''}`}
                  >
                    <button
                      type="button"
                      className={`pricing-matrix__btn${plan.featured ? ' pricing-matrix__btn--featured' : ''}`}
                      onClick={() => onSelectPlan?.(plan.id)}
                    >
                      {christmasOffer && plan.id !== 'free' ? `Get ${plan.name} free` : plan.cta}
                    </button>
                  </td>
                ))}
              </tr>
            </tfoot>
          </table>
        </div>
      </div>

      <p className="pricing-matrix-footnote">
        {christmasOffer
          ? 'One Christmas pass per account. Moving from Pro to Max keeps the original expiry date.'
          : 'Pro (₱58) and Max (₱290) unlock automatically for 30 days via GCash, Maya, or QR Ph. All checks remain strictly passive and read-only.'}
      </p>
    </section>
  );
}
