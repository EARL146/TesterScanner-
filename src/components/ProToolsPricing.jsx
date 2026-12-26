import React from 'react';
import { AlertCircle, ArrowLeft, ArrowRight, Check, QrCode, Sparkles } from 'lucide-react';
import { Link } from '../lib/router';
import { formatDate } from '../services/securityApi';
import { christmasOffer } from '../lib/christmas';
import { ChristmasPrice, ChristmasLabel } from './ChristmasOffer';

const PRO_FEATURES = [
  'Findings-specific configs for five platforms',
  'CAA DNS suggestions and CSP guidance',
  'Downloadable Markdown report',
  'Copy-ready AI fix prompt'
];

const MAX_FEATURES = [
  'Passive inspection of public, same-origin JavaScript bundles',
  'Public API endpoints and client-side config inventory',
  'Recognizable API keys, tokens, and credential patterns',
  'Masked evidence grouped by risk, coverage, and limits'
];

function FeatureList({ items }) {
  return <ul className="pro-tools-price-card__features">{items.map((item) => <li key={item}><Check size={15} aria-hidden="true" /><span>{item}</span></li>)}</ul>;
}

export default function ProToolsPricing({ report, payError, onStartCheckout }) {
  const host = report?.host || 'this domain';

  return <section className="pro-tools-view" aria-labelledby="pro-tools-title">
    <img className="pro-tools-view__mark" src="/assets/logo-icon.svg" alt="" aria-hidden="true" />
    <header className="pro-tools-view__header">
      <div>
        <span className="section-kicker">REPORT / PRO TOOLS</span>
        <h1 id="pro-tools-title">Pro tools</h1>
        <p><b>TARGET:</b> {host} <i /> {formatDate(report?.assessedAt)} <i /> {christmasOffer ? '30 days free' : '30-day access via QR Ph / GCash / Maya'}</p>
      </div>
      <Link className="button button--secondary" to={`/reports/${encodeURIComponent(report?.id || '')}`}><ArrowLeft size={15} /> Back to report</Link>
    </header>

    <div className="pro-tools-plan-grid">
      <article className="pro-tools-price-card">
        <div className="pro-tools-price-card__eyebrow">01 · PRO REMEDIATION</div>
        <div className="pro-tools-price-card__price">{christmasOffer ? <ChristmasPrice original="₱58" /> : <><strong>₱58</strong><span>~$1 USD · 30 days</span></>}</div>
        <p className="pro-tools-price-card__description">Practical fix guides and ready-to-paste server configs for this domain.</p>
        <FeatureList items={PRO_FEATURES} />
        <button
          type="button"
          className="button button--secondary pro-tools-price-card__button"
          onClick={() => onStartCheckout?.('pro')}
        >
          Upgrade to Pro <ArrowRight size={15} />
        </button>
      </article>

      <article className="pro-tools-price-card pro-tools-price-card--max">
        <div className="pro-tools-price-card__eyebrow"><span>02 · MAX · PRO + FRONTEND SCAN</span><span className="pro-tools-recommended">RECOMMENDED</span></div>
        <div className="pro-tools-price-card__price">{christmasOffer ? <ChristmasPrice original="₱290" /> : <><strong>₱290</strong><span>~$5 USD · 30 days</span></>}</div>
        <div className="pro-tools-price-card__includes-pro"><Check size={18} strokeWidth={2.5} aria-hidden="true" /><span>INCLUDES FULL ACCESS TO {christmasOffer ? '' : '₱58 '}PRO PLAN</span></div>
        <span className="pro-tools-price-card__list-label">PLUS FRONTEND SCAN:</span>
        <FeatureList items={MAX_FEATURES} />
        <button
          type="button"
          className="button button--primary pro-tools-price-card__button"
          onClick={() => onStartCheckout?.('max')}
        >
          Upgrade to Max <ArrowRight size={15} />
        </button>
      </article>
    </div>

    <section className="pro-tools-included" aria-label="Included remediation pack">
      <div className="pro-tools-included__details">
        <span className="pro-tools-included__eyebrow"><Sparkles size={13} /> INCLUDED IN PRO &amp; MAX · REMEDIATION PACK</span>
        <div className="pro-tools-platforms" aria-label="Supported platforms">
          <span>Cloudflare</span><span>Apache / WordPress</span><span>Nginx</span><span>Vercel</span><span>Netlify</span>
        </div>
      </div>
      <div className="pro-tools-code-preview" aria-label="Example configuration preview">
        <code>Strict-Transport-Security: max-age=31536000</code>
        <code>Content-Security-Policy: default-src 'self'</code>
        <code>X-Frame-Options: DENY</code>
      </div>
    </section>

    {christmasOffer ? <ChristmasLabel /> : <div className="pro-tools-disclaimer"><QrCode size={15} /><span>Instant automatic unlock via GCash, Maya, or QR Ph with unique centavo verification. TesterScan does not modify your site.</span></div>}
    {import.meta.env.DEV && !christmasOffer && <nav className="pro-tools-preview-actions" aria-label="Local plan previews">
      <span>LOCAL PREVIEW · NO PAYMENT</span>
      <a href={`/reports/${encodeURIComponent(report?.id || '')}/pro?preview=pro`}>Preview Pro</a>
      <a href={`/reports/${encodeURIComponent(report?.id || '')}/pro?preview=max`}>Preview Max</a>
    </nav>}
    {payError && <div className="form-error remediation-error" role="alert"><AlertCircle size={15} /><span>{payError}</span></div>}
  </section>;
}
