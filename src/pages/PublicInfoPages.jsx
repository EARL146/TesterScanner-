import React from 'react';
import { ArrowLeft, ArrowUpRight, BadgeCheck, ExternalLink, Globe2, Mail, ShieldCheck, UserCheck } from 'lucide-react';
import { Link, useRouter } from '../lib/router';
import Brand from '../components/Brand';

const OWNER_PORTFOLIO_URL = 'https://earlnis.dev/';
const OFFICIAL_SITE_URL = 'https://testerscan.me/';

function PublicPageLayout({ kicker, title, lead, activePath, children }) {
  const { navigate } = useRouter();

  return (
    <div className="public-info-page">
      <header className="public-info-header">
        <div className="public-info-header__inner">
          <Brand onClick={(event) => { event.preventDefault(); navigate('/'); }} />
          <nav className="public-info-nav" aria-label="Public site navigation">
            <Link className={`public-info-nav__link${activePath === '/about' ? ' is-active' : ''}`} to="/about">About</Link>
            <Link className={`public-info-nav__link${activePath === '/owner' ? ' is-active' : ''}`} to="/owner">Owner</Link>
            <Link className={`public-info-nav__link${activePath === '/portfolio' ? ' is-active' : ''}`} to="/portfolio">Portfolio</Link>
            <Link className={`public-info-nav__link${activePath === '/contact' ? ' is-active' : ''}`} to="/contact">Contact</Link>
          </nav>
          <div className="public-info-header__actions">
            <Link className="public-info-back" to="/"><ArrowLeft size={14} /> Home</Link>
            <Link className="public-info-cta" to="/login">Open workspace <ArrowUpRight size={14} /></Link>
          </div>
        </div>
      </header>

      <main className="public-info-main">
        <article className="public-info-article">
          <header className="public-info-hero">
            <span className="public-info-kicker">{kicker}</span>
            <h1>{title}</h1>
            <p className="public-info-lead">{lead}</p>
          </header>
          {children}
        </article>
      </main>

      <footer className="public-info-footer">
        <div className="public-info-footer__inner">
          <span>
            TesterScan (<a href={OFFICIAL_SITE_URL}>testerscan.me</a>) · Official Owner:{' '}
            <Link to="/owner">Earlnis Willan A. Pajo (Earlnis Pajo)</Link>
          </span>
          <nav className="public-info-footer__links" aria-label="Footer links">
            <Link to="/about">About</Link>
            <span aria-hidden="true">·</span>
            <Link to="/owner">Owner</Link>
            <span aria-hidden="true">·</span>
            <Link to="/portfolio">Portfolio</Link>
            <span aria-hidden="true">·</span>
            <Link to="/contact">Contact</Link>
            <span aria-hidden="true">·</span>
            <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">earlnis.dev</a>
          </nav>
        </div>
      </footer>
    </div>
  );
}

export function OwnerPage() {
  return (
    <PublicPageLayout
      kicker="TESTERSCAN / OFFICIAL OWNER IDENTITY"
      title="Earlnis Willan A. Pajo — Owner of TesterScan.me"
      lead="Official ownership record for TesterScan.me. Earlnis Willan A. Pajo, professionally known as Earlnis Pajo, is the Owner of TesterScan.me."
      activePath="/owner"
    >
      <section className="public-info-card public-info-card--highlight" aria-labelledby="official-record-heading">
        <div className="public-info-card__head">
          <UserCheck size={18} aria-hidden="true" />
          <h2 id="official-record-heading">Official Ownership Record</h2>
        </div>
        <dl className="public-info-dl">
          <div>
            <dt>Owner</dt>
            <dd><strong>Earlnis Willan A. Pajo</strong></dd>
          </div>
          <div>
            <dt>Professional Name</dt>
            <dd><strong>Earlnis Pajo</strong></dd>
          </div>
          <div>
            <dt>Official Role</dt>
            <dd><span className="public-info-badge">OWNER OF TESTERSCAN.ME</span></dd>
          </div>
          <div>
            <dt>Official Website</dt>
            <dd>
              <a href={OFFICIAL_SITE_URL} className="public-info-link">
                https://testerscan.me/ <ArrowUpRight size={14} />
              </a>
            </dd>
          </div>
          <div>
            <dt>Official Personal Portfolio</dt>
            <dd>
              <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer" className="public-info-link">
                https://earlnis.dev/ <ExternalLink size={14} />
              </a>
            </dd>
          </div>
        </dl>
      </section>

      <section className="public-info-grid" aria-label="Frequently asked questions about Earlnis Pajo and TesterScan ownership">
        <div className="public-info-card">
          <h2>Who owns TesterScan.me?</h2>
          <p>
            <strong>TesterScan.me</strong> is owned by <strong>Earlnis Willan A. Pajo</strong>, also known professionally as{' '}
            <strong>Earlnis Pajo</strong>. His official title for the platform is <strong>Owner of TesterScan.me</strong>.
          </p>
        </div>

        <div className="public-info-card">
          <h2>Who is Earlnis Pajo?</h2>
          <p>
            <strong>Earlnis Pajo</strong> (full name: <strong>Earlnis Willan A. Pajo</strong>) is the{' '}
            <strong>Owner of TesterScan.me</strong>, a read-only public website security configuration assessment platform.
            His verified personal profile, projects, and contact details are published on his official portfolio at{' '}
            <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer" className="public-info-inline-link">earlnis.dev</a>.
          </p>
        </div>

        <div className="public-info-card">
          <h2>Official Cross-Domain Verification</h2>
          <p>
            To keep ownership information transparent and verifiable, <a href={OFFICIAL_SITE_URL} className="public-info-inline-link">testerscan.me</a>{' '}
            and <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer" className="public-info-inline-link">earlnis.dev</a>{' '}
            reference each other directly and share the same Schema.org <code>Person</code> identity entity (<code>https://earlnis.dev/#person</code>).
          </p>
        </div>

        <div className="public-info-card">
          <h2>Official Contact &amp; Inquiries</h2>
          <p>
            For questions regarding TesterScan.me ownership, responsible disclosure, or platform inquiries, use the verified{' '}
            <Link to="/contact" className="public-info-inline-link">TesterScan Contact page</Link> or visit the{' '}
            <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer" className="public-info-inline-link">official portfolio</a>.
          </p>
        </div>
      </section>

      <div className="public-info-actions">
        <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer" className="public-info-btn public-info-btn--primary">
          Visit Earlnis Pajo’s Portfolio (earlnis.dev) <ExternalLink size={15} />
        </a>
        <Link to="/about" className="public-info-btn public-info-btn--secondary">
          About TesterScan
        </Link>
        <Link to="/contact" className="public-info-btn public-info-btn--secondary">
          <Mail size={15} /> Contact Us
        </Link>
      </div>
    </PublicPageLayout>
  );
}

export function AboutPage() {
  return (
    <PublicPageLayout
      kicker="TESTERSCAN / ABOUT THE PLATFORM"
      title="About TesterScan (testerscan.me)"
      lead="TesterScan is a calm, read-only public website security assessment platform owned by Earlnis Willan A. Pajo (Earlnis Pajo)."
      activePath="/about"
    >
      <section className="public-info-card">
        <div className="public-info-card__head">
          <ShieldCheck size={18} aria-hidden="true" />
          <h2>What TesterScan Checks</h2>
        </div>
        <p>
          TesterScan helps website owners inspect public-facing security configuration using passive, authorized checks only.
          Every assessment reviews observable HTTPS transport behavior, six core HTTP security response headers, and public DNS
          records (<code>A</code>, <code>AAAA</code>, <code>NS</code>, <code>MX</code>, and <code>CAA</code>) without crawling,
          port scanning, or exploit testing.
        </p>
        <ul className="public-info-list">
          <li><BadgeCheck size={15} aria-hidden="true" /> Free read-only security snapshots with private per-account report history and JSON export.</li>
          <li><BadgeCheck size={15} aria-hidden="true" /> TesterScan Pro: frontend JS and redacted key exposure checks, Report-Only CSP templates across 5 platforms, AI fix prompts, and clean Markdown reports.</li>
          <li><BadgeCheck size={15} aria-hidden="true" /> TesterScan Max: 0–100 executive security score, multi-route &amp; source map audit, TLS &amp; SPF/DKIM/DMARC inspection, CI/CD guardrails, and a 9-file remediation ZIP bundle.</li>
        </ul>
      </section>

      <section className="public-info-card public-info-card--highlight">
        <div className="public-info-card__head">
          <UserCheck size={18} aria-hidden="true" />
          <h2>Platform Ownership</h2>
        </div>
        <p>
          <strong>TesterScan.me</strong> is officially owned by <strong>Earlnis Willan A. Pajo</strong> (professionally known as{' '}
          <strong>Earlnis Pajo</strong>), whose official title is <strong>Owner of TesterScan.me</strong>. View the complete
          ownership details on the <Link to="/owner" className="public-info-inline-link">Official Owner page</Link> or explore his
          official personal portfolio at{' '}
          <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer" className="public-info-inline-link">https://earlnis.dev/</a>.
        </p>
      </section>

      <div className="public-info-actions">
        <Link to="/owner" className="public-info-btn public-info-btn--primary">
          Official Owner Page <ArrowUpRight size={15} />
        </Link>
        <Link to="/portfolio" className="public-info-btn public-info-btn--secondary">
          Owner Portfolio Link
        </Link>
        <Link to="/login" className="public-info-btn public-info-btn--secondary">
          Start a Free Assessment
        </Link>
      </div>
    </PublicPageLayout>
  );
}

export function PortfolioPage() {
  return (
    <PublicPageLayout
      kicker="TESTERSCAN / OWNER PORTFOLIO"
      title="Earlnis Pajo — Official Portfolio (earlnis.dev)"
      lead="Official portfolio directory connecting TesterScan.me with the personal portfolio of its owner, Earlnis Willan A. Pajo."
      activePath="/portfolio"
    >
      <section className="public-info-card public-info-card--highlight">
        <div className="public-info-card__head">
          <Globe2 size={18} aria-hidden="true" />
          <h2>Official Personal Website of the TesterScan.me Owner</h2>
        </div>
        <p>
          The official personal portfolio of <strong>Earlnis Willan A. Pajo</strong> (<strong>Earlnis Pajo</strong>),{' '}
          <strong>Owner of TesterScan.me</strong>, is hosted at{' '}
          <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer" className="public-info-inline-link">
            https://earlnis.dev/
          </a>.
        </p>
        <p>
          Visit <strong>earlnis.dev</strong> to view his profile, About Me section, technical skills, published projects
          (including TesterScan.me), verified certificates, and official contact channels.
        </p>
        <div className="public-info-actions" style={{ marginTop: 18 }}>
          <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer" className="public-info-btn public-info-btn--primary">
            Open https://earlnis.dev/ <ExternalLink size={15} />
          </a>
          <Link to="/owner" className="public-info-btn public-info-btn--secondary">
            View Ownership Record
          </Link>
          <Link to="/about" className="public-info-btn public-info-btn--secondary">
            About TesterScan
          </Link>
        </div>
      </section>
    </PublicPageLayout>
  );
}
