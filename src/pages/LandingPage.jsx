import Artwork from '../components/Artwork.jsx';
import React, { useEffect, useState } from 'react';
import {
  ArrowRight, ArrowUpRight, BadgeCheck, ChevronDown, ChevronRight,
  Database, FileCheck2, Globe2, LockKeyhole, ScanLine,
  ShieldCheck, Waypoints, X
} from 'lucide-react';
import { Link } from '../lib/router';
import MacWorkspacePreview from '../components/MacWorkspacePreview';
import LandingPricingSection from '../components/LandingPricingSection';
import HeroMetricsBar from '../components/HeroMetricsBar';
import { ChristmasOfferLink } from '../components/ChristmasOffer';
import NewYearGreeting from '../components/NewYearGreeting';

const features = [
  {
    icon: ShieldCheck,
    number: '01',
    label: 'SNAPSHOT',
    title: 'Website Security Snapshot',
    text: 'See the public-facing configuration a safe homepage check can actually observe.',
    image: '/assets/testerscan-feature-01-snapshot.webp',
    imageAlt: 'Black and white engraved eye illustration for a website security snapshot'
  },
  {
    icon: LockKeyhole,
    number: '02',
    label: 'TRANSPORT',
    title: 'HTTPS & Transport',
    text: 'Confirm HTTPS responds, review the HTTP upgrade path, and check for HSTS.',
    image: '/assets/testerscan-feature-02-transport.webp',
    imageAlt: 'Engraved castle gate and key representing HTTPS transport protection'
  },
  {
    icon: ScanLine,
    number: '03',
    label: 'HEADERS',
    title: 'Security Headers',
    text: 'Review common browser protection headers with the exact response evidence.',
    image: '/assets/testerscan-feature-03-headers.webp',
    imageAlt: 'Engraved shield with radiating lines representing security headers'
  },
  {
    icon: Waypoints,
    number: '04',
    label: 'DOMAIN',
    title: 'Domain & DNS',
    text: 'View public A, AAAA, NS, MX, and CAA records resolved for the domain.',
    image: '/assets/testerscan-feature-04-dns.webp',
    imageAlt: 'Engraved compass over a star field representing domain and DNS records'
  },
  {
    icon: FileCheck2,
    number: '05',
    label: 'GUIDANCE',
    title: 'Clear Recommendations',
    text: 'Turn each observed gap into a practical next step, written in plain language.',
    image: '/assets/testerscan-feature-05-guidance.webp',
    imageAlt: 'Engraved checklist and quill representing clear security guidance'
  },
  {
    icon: Database,
    number: '06',
    label: 'PRIVACY',
    title: 'Private Scan History',
    text: 'Keep reports you choose to save in this browser and export them as JSON.',
    image: '/assets/testerscan-feature-06-privacy.webp',
    imageAlt: 'Engraved hourglass beside a vault representing private scan history'
  }
];

const steps = [
  { number: '01', title: 'Enter a website', text: 'Add a public domain you own or have permission to assess.', icon: Globe2, image: '/assets/testerscan-step-01-enter-website.webp' },
  { number: '02', title: 'Review public signals', text: 'TesterScan checks homepage headers and public DNS. No exploit tests.', icon: ScanLine, image: '/assets/testerscan-step-02-review-signals.webp' },
  { number: '03', title: 'Choose what to fix', text: 'Read the evidence, understand the limits, and export a report.', icon: ShieldCheck, image: '/assets/testerscan-step-03-choose-fix.webp' }
];

function QuickDomainCheck({ onOpenWorkspace }) {
  const [target, setTarget] = useState('');

  const submit = (event) => {
    event.preventDefault();
    onOpenWorkspace(target.trim());
  };

  return (
    <form className="quick-check" onSubmit={submit} noValidate>
      <label className="sr-only" htmlFor="quick-domain">Enter your website URL</label>
      <div className="quick-check__field">
        <input
          id="quick-domain"
          type="url"
          inputMode="url"
          autoComplete="url"
          placeholder="Enter your website URL..."
          value={target}
          onChange={(event) => setTarget(event.target.value)}
        />
        <button className="button button--primary" type="submit">Scan now <ArrowRight size={14} /></button>
      </div>
    </form>
  );
}

const navItems = [
  { href: '#top', label: 'Home' },
  { href: '#how-it-works', label: 'How it works' },
  { href: '#features', label: 'Features' },
  { href: '#pricing', label: 'Pricing' },
  { href: '#security', label: 'Security' },
  { href: '/contact', label: 'Contact Us', route: true }
];

export default function LandingPage({ onOpenWorkspace, onSelectPlan, metricsReady = true }) {
  const [menuOpen, setMenuOpen] = useState(false);
  const closeMenu = () => setMenuOpen(false);

  useEffect(() => {
    if (!menuOpen) return undefined;
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';

    const onKeyDown = (event) => {
      if (event.key === 'Escape') setMenuOpen(false);
    };
    const onResize = () => {
      if (window.innerWidth > 760) setMenuOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    window.addEventListener('resize', onResize);
    return () => {
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', onKeyDown);
      window.removeEventListener('resize', onResize);
    };
  }, [menuOpen]);

  return (
    <div className="landing-page">
      <header className="marketing-header">
        <div className="marketing-header__inner">
          <div className="marketing-header__brand">
            <a
              className="brand brand--compact"
              href="#top"
              onClick={(event) => { event.preventDefault(); closeMenu(); window.scrollTo({ top: 0, behavior: 'smooth' }); }}
              aria-label="TesterScan home"
            >
              <img className="brand__mark" src="/assets/logo-icon.svg" alt="" />
              <span className="brand__wordmark">
                <span>Tester</span><span>Scan</span>
              </span>
            </a>
          </div>
          <nav className="marketing-nav" aria-label="Main navigation">
            <div className="marketing-nav__list">
              {navItems.map(({ href, label, route }) => route ? (
                <Link key={href} className="marketing-nav__link" to={href} onClick={closeMenu}>{label}</Link>
              ) : (
                <a key={href} className="marketing-nav__link" href={href} onClick={closeMenu}>{label}</a>
              ))}
            </div>
          </nav>
          <div className="marketing-header__actions">
            <button className="button button--small button--primary marketing-header__workspace" onClick={() => { closeMenu(); onOpenWorkspace(); }}>Open workspace <ArrowUpRight size={14} /></button>
            <button type="button" className="menu-toggle" aria-label={menuOpen ? 'Close navigation' : 'Open navigation'} aria-expanded={menuOpen} onClick={() => setMenuOpen(!menuOpen)}>
              <span /><span />
            </button>
          </div>
        </div>
      </header>

      {menuOpen && (
        <div className="mobile-fullscreen-menu" role="dialog" aria-modal="true" aria-label="Mobile navigation">
          <div className="mobile-fullscreen-menu__bg" aria-hidden="true">
            <Artwork src="/assets/mythic-warrior-hero.webp" alt="" />
          </div>

          <div className="mobile-fullscreen-menu__top">
            <a
              href="#top"
              className="mobile-fullscreen-menu__brand"
              onClick={(event) => { event.preventDefault(); closeMenu(); window.scrollTo({ top: 0, behavior: 'smooth' }); }}
            >
              <span>Tester</span>
              <span>Scan</span>
            </a>

            <div className="mobile-fullscreen-menu__actions">
              <button
                type="button"
                className="mobile-fullscreen-menu__workspace"
                onClick={() => { closeMenu(); onOpenWorkspace(); }}
              >
                OPEN WORKSPACE
              </button>
              <button
                type="button"
                className="mobile-fullscreen-menu__close"
                aria-label="Close navigation"
                onClick={closeMenu}
              >
                <X size={24} strokeWidth={1.6} />
              </button>
            </div>
          </div>

          <nav className="mobile-fullscreen-menu__nav" aria-label="Mobile navigation links">
            {navItems.map(({ href, label, route }, idx) => {
              const content = <><span>{label}</span><ChevronDown size={16} strokeWidth={1.8} className="mobile-fullscreen-menu__chevron" /></>;
              const props = {
                className: 'mobile-fullscreen-menu__link',
                style: { '--item-index': idx },
                onClick: closeMenu
              };
              return route
                ? <Link key={href} {...props} to={href}>{content}</Link>
                : <a key={href} {...props} href={href}>{content}</a>;
            })}
          </nav>

          <div className="mobile-fullscreen-menu__bottom">
            <button
              type="button"
              className="mobile-fullscreen-menu__cta"
              onClick={() => { closeMenu(); onOpenWorkspace(); }}
            >
              <span>Start a safe assessment</span>
              <ArrowUpRight size={20} strokeWidth={2} />
            </button>
            <div className="mobile-fullscreen-menu__foot">
              <img src="/assets/logo-icon.svg" alt="" />
              <span>TESTERSCANNER · SECURITY SNAPSHOT</span>
            </div>
          </div>
        </div>
      )}

      <main>
        <NewYearGreeting />
        <section className="hero section-wrap" id="top">
          <div className="hero__copy">
            <ChristmasOfferLink />
            <h1>See your website’s security <span>clearly.</span></h1>
            <p className="hero__subtitle">Start with a free configuration snapshot, then choose report-specific fixes or add a deeper frontend scan.</p>
            <div className="hero__actions">
              <button className="button button--primary button--large" onClick={() => onOpenWorkspace()}>Start a free assessment <ArrowRight size={17} /></button>
              <a className="text-link" href="#features">Explore capabilities <ArrowRight size={15} /></a>
            </div>
            <QuickDomainCheck onOpenWorkspace={onOpenWorkspace} />
            <HeroMetricsBar ready={metricsReady} />
          </div>

          <figure className="hero__visual">
            <div className="hero-art__halo" aria-hidden="true" />
            <Artwork className="hero-art__image" src="/assets/mythic-warrior-hero.webp" alt="Black-and-white engraving of an armored warrior holding a sword and shield" fetchpriority="high" />
          </figure>
        </section>

        <MacWorkspacePreview />

        <section className="how-section" id="how-it-works">
          <div className="section-wrap section-block">
            <div className="section-heading section-heading--center">
              <span className="section-kicker">A simple workflow</span>
              <h2>From domain to <span>clear next steps.</span></h2>
            </div>
            <div className="steps-grid">
              {steps.map(({ number, title, text, icon: Icon, image }, index) => (
                <article className="step-card" key={number}>
                  <div className="step-card__art">
                    {image ? <Artwork sizes="(max-width: 640px) 90vw, 360px" className={`step-card__art-image${number === '01' ? ' step-card__art-image--portrait' : ''}`} src={image} alt="" loading="lazy" /> : <Icon size={48} strokeWidth={1.3} />}
                    <span>{number}</span>
                  </div>
                  <div className="step-card__number">STEP {number}{index < steps.length - 1 && <ChevronRight size={14} />}</div>
                  <h3>{title}</h3>
                  <p>{text}</p>
                </article>
              ))}
            </div>
          </div>
        </section>

        <section className="section-wrap section-block features-section" id="features">
          <div className="section-heading">
            <span className="section-kicker">Focused public signals</span>
            <h2>Useful signals, <span>without the noise.</span></h2>
            <p>TesterScan focuses on checks you can verify and act on. Every finding includes evidence and context.</p>
          </div>
          <div className="feature-grid">
            {features.map(({ icon: Icon, number, label, title, text, image, imageAlt }) => (
              <article className="feature-card" key={number}>
                <div className="feature-card__top">
                  <span className="feature-card__number">{number}<i>/</i><small>{label}</small></span>
                  <span className="feature-icon"><Icon size={17} strokeWidth={1.7} /></span>
                </div>
                <h3>{title}</h3>
                <p>{text}</p>
                {image
                  ? <Artwork sizes="(max-width: 640px) 90vw, 360px" className="feature-card__image" src={image} alt={imageAlt} loading="lazy" />
                  : <div className="feature-card__art-placeholder" aria-hidden="true"><Icon size={54} strokeWidth={1.1} /></div>}
              </article>
            ))}
          </div>
        </section>

        <section className="scope-section section-wrap section-block" id="security">
          <div className="scope-card">
            <div className="scope-card__art">
              <Artwork loading="lazy"
                className="scope-card__image"
                src="/assets/testerscan-scope-compass-alpha.webp"
                alt="Black-and-white engraved compass representing responsible, bounded security checks"
                width="240"
                height="240"
                decoding="async"
              />
            </div>
            <div className="scope-card__copy">
              <span className="section-kicker">Designed for responsible checks</span>
              <h2>Know exactly what the assessment does.</h2>
              <p>TesterScan checks a public domain’s homepage response and public DNS records. It does not crawl pages, enumerate ports, submit forms, or attempt to exploit vulnerabilities.</p>
              <ul>
                <li><BadgeCheck size={16} /> You confirm you’re authorized before each assessment.</li>
                <li><BadgeCheck size={16} /> The service follows only same-host and www redirects.</li>
                <li><BadgeCheck size={16} /> Reports explain what this lightweight check cannot prove.</li>
              </ul>
          <button className="button button--secondary" onClick={() => onOpenWorkspace()}>Review assessment scope <ArrowRight size={16} /></button>
            </div>
          </div>
        </section>

        <LandingPricingSection onSelectPlan={(tier) => (onSelectPlan ? onSelectPlan(tier) : onOpenWorkspace())} />

        <section className="closing-section section-wrap" id="about">
          <div className="closing-card">
            <div><span className="section-kicker">Make the first check count</span><h2>Start with what the public can see.</h2></div>
            <button className="button button--primary" onClick={() => onOpenWorkspace()}>Open workspace <ArrowUpRight size={16} /></button>
          </div>
        </section>
      </main>

      <footer className="marketing-footer section-wrap">
        <a
          className="brand brand--compact marketing-footer__brand"
          href="#top"
          onClick={(event) => { event.preventDefault(); window.scrollTo({ top: 0, behavior: 'smooth' }); }}
          aria-label="TesterScan home"
        >
          <img className="brand__mark" src="/assets/logo-icon.svg" alt="" />
          <span className="brand__wordmark">
            <span>Tester</span><span>Scan</span>
          </span>
        </a>
        <div className="marketing-footer__right">
          <Link className="marketing-footer__contact" to="/about">About</Link>
          <span className="marketing-footer__sep" aria-hidden="true">·</span>
          <Link className="marketing-footer__contact" to="/owner">Owner</Link>
          <span className="marketing-footer__sep" aria-hidden="true">·</span>
          <Link className="marketing-footer__contact" to="/portfolio">Portfolio</Link>
          <span className="marketing-footer__sep" aria-hidden="true">·</span>
          <Link className="marketing-footer__contact" to="/contact">Contact</Link>
          <span className="marketing-footer__sep" aria-hidden="true">·</span>
          <a className="marketing-footer__contact" href="/terms/">Terms</a>
          <span className="marketing-footer__sep" aria-hidden="true">·</span>
          <a className="marketing-footer__contact" href="/privacy/">Privacy</a>
          <span className="marketing-footer__sep" aria-hidden="true">·</span>
          <a className="marketing-footer__contact" href="https://earlnis.dev/" target="_blank" rel="noopener noreferrer">earlnis.dev</a>
          <span className="marketing-footer__sep" aria-hidden="true">·</span>
          <span className="marketing-footer__meta">Owned by Earlnis Pajo · © {new Date().getFullYear()} TesterScan</span>
        </div>
      </footer>
    </div>
  );
}
