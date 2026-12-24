import Artwork from '../components/Artwork.jsx';
import React from 'react';
import { ArrowUpRight } from 'lucide-react';
import { Link, useRouter } from '../lib/router';

const OWNER_PORTFOLIO_URL = 'https://earlnis.dev/';
const OFFICIAL_SITE_URL = 'https://testerscan.me/';

export function EditorialShell({ activePath, children }) {
  const { navigate } = useRouter();

  return (
    <div className="ed-page">
      <header className="ed-header">
        <div className="ed-header__inner">
          <a
            className="ed-brand"
            href="/"
            onClick={(event) => {
              event.preventDefault();
              navigate('/');
            }}
            aria-label="TesterScan home"
          >
            <img className="ed-brand__mark" src="/assets/logo-icon.svg" alt="" width="30" height="30" />
            <span className="ed-brand__name">TesterScan</span>
          </a>

          <nav className="ed-nav" aria-label="Primary navigation">
            <Link className={`ed-nav__link${activePath === '/' ? ' is-active' : ''}`} to="/">Home</Link>
            <Link className={`ed-nav__link${activePath === '/about' ? ' is-active' : ''}`} to="/about">About</Link>
            <Link className={`ed-nav__link${activePath === '/owner' ? ' is-active' : ''}`} to="/owner">Owner</Link>
            <Link className={`ed-nav__link${activePath === '/portfolio' ? ' is-active' : ''}`} to="/portfolio">Portfolio</Link>
            <Link className={`ed-nav__link${activePath === '/contact' ? ' is-active' : ''}`} to="/contact">Contact</Link>
          </nav>

          <div className="ed-header__actions">
            <Link className="ed-workspace-btn" to="/login">
              Open workspace <ArrowUpRight size={14} strokeWidth={2} />
            </Link>
          </div>
        </div>
      </header>

      <main className="ed-main">
        {children}
      </main>

      <footer className="ed-footer">
        <div className="ed-footer__inner">
          <div className="ed-footer__left">
            <span className="ed-footer__brand">TesterScan</span>
            <span className="ed-footer__dot" aria-hidden="true">·</span>
            <span>Owned by <Link to="/owner">Earlnis Willan A. Pajo (Earlnis Pajo)</Link></span>
          </div>
          <nav className="ed-footer__links" aria-label="Footer navigation">
            <Link to="/about">About</Link>
            <Link to="/owner">Owner</Link>
            <Link to="/portfolio">Portfolio</Link>
            <Link to="/contact">Contact</Link>
            <a href="/terms/">Terms</a>
            <a href="/privacy/">Privacy</a>
            <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">earlnis.dev ↗</a>
          </nav>
        </div>
      </footer>
    </div>
  );
}

export function OwnerPage() {
  return (
    <EditorialShell activePath="/owner">
      <article className="ed-doc">
        <header className="ed-masthead ed-masthead--split">
          <div className="ed-masthead__copy">
            <p className="ed-index">RECORD 01 · OWNERSHIP</p>
            <h1>Earlnis Willan A. Pajo</h1>
            <p className="ed-lead">
              Professionally known as <strong>Earlnis Pajo</strong> — official <strong>Owner of TesterScan.me</strong>.
              This page publishes the canonical ownership record connecting TesterScan and its owner’s personal portfolio.
            </p>
          </div>
          <figure className="ed-masthead__art" aria-hidden="true">
            <Artwork
              src="/assets/testerscan-scope-compass-alpha.webp"
              alt=""
              width="210"
              height="210"
              decoding="async"
            />
          </figure>
        </header>

        <div className="ed-grid">
          <aside className="ed-rail" aria-label="Document metadata">
            <div className="ed-rail__block">
              <span className="ed-rail__label">Document</span>
              <span className="ed-rail__val">Official Ownership Record</span>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Official Role</span>
              <span className="ed-rail__val">OWNER OF TESTERSCAN.ME</span>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Domains</span>
              <a className="ed-rail__link" href={OFFICIAL_SITE_URL}>testerscan.me</a>
              <a className="ed-rail__link" href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">earlnis.dev ↗</a>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Entity ID</span>
              <code className="ed-rail__code">earlnis.dev/#person</code>
            </div>
          </aside>

          <div className="ed-body">
            <section className="ed-section" aria-labelledby="identity-ledger">
              <div className="ed-section__head">
                <span className="ed-num">01</span>
                <h2 id="identity-ledger">Official Identity Specification</h2>
              </div>
              <dl className="ed-ledger">
                <div className="ed-ledger__row">
                  <dt>Owner</dt>
                  <dd>Earlnis Willan A. Pajo</dd>
                </div>
                <div className="ed-ledger__row">
                  <dt>Professional Name</dt>
                  <dd>Earlnis Pajo</dd>
                </div>
                <div className="ed-ledger__row">
                  <dt>Official Role</dt>
                  <dd>OWNER OF TESTERSCAN.ME</dd>
                </div>
                <div className="ed-ledger__row">
                  <dt>Official Website</dt>
                  <dd><a href={OFFICIAL_SITE_URL}>https://testerscan.me/</a></dd>
                </div>
                <div className="ed-ledger__row">
                  <dt>Official Portfolio</dt>
                  <dd>
                    <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">
                      https://earlnis.dev/ <ArrowUpRight size={14} className="ed-inline-arrow" />
                    </a>
                  </dd>
                </div>
              </dl>
            </section>

            <section className="ed-section" aria-labelledby="who-owns">
              <div className="ed-section__head">
                <span className="ed-num">02</span>
                <h2 id="who-owns">Who owns TesterScan.me?</h2>
              </div>
              <p>
                <strong>TesterScan.me</strong> is owned by <strong>Earlnis Willan A. Pajo</strong>, who uses the
                professional name <strong>Earlnis Pajo</strong>. His sole official title on this platform is{' '}
                <strong>Owner of TesterScan.me</strong>.
              </p>
            </section>

            <section className="ed-section" aria-labelledby="who-is">
              <div className="ed-section__head">
                <span className="ed-num">03</span>
                <h2 id="who-is">Who is Earlnis Pajo?</h2>
              </div>
              <p>
                <strong>Earlnis Pajo</strong> (full name: <strong>Earlnis Willan A. Pajo</strong>) is the{' '}
                <strong>Owner of TesterScan.me</strong>, a read-only public website security configuration assessment
                platform. His verified personal profile, skills, published projects, and contact details are maintained
                at his official portfolio,{' '}
                <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">earlnis.dev</a>.
              </p>
            </section>

            <section className="ed-section" aria-labelledby="verification">
              <div className="ed-section__head">
                <span className="ed-num">04</span>
                <h2 id="verification">Cross-Domain Entity Verification</h2>
              </div>
              <p>
                Both <a href={OFFICIAL_SITE_URL}>testerscan.me</a> and{' '}
                <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">earlnis.dev</a> reference each
                other directly and share a single Schema.org <code>Person</code> identifier (
                <code>https://earlnis.dev/#person</code>) linked as the <code>owner</code> of the TesterScan{' '}
                <code>Organization</code> entity (<code>https://testerscan.me/#organization</code>).
              </p>
              <div className="ed-action-strip">
                <a className="ed-btn ed-btn--solid" href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">
                  Visit earlnis.dev <ArrowUpRight size={15} />
                </a>
                <Link className="ed-btn ed-btn--ghost" to="/about">Read platform overview</Link>
                <Link className="ed-btn ed-btn--ghost" to="/contact">Contact TesterScan</Link>
              </div>
            </section>
          </div>
        </div>
      </article>
    </EditorialShell>
  );
}

export function AboutPage() {
  return (
    <EditorialShell activePath="/about">
      <article className="ed-doc">
        <header className="ed-masthead ed-masthead--split">
          <div className="ed-masthead__copy">
            <p className="ed-index">RECORD 02 · PLATFORM</p>
            <h1>About TesterScan</h1>
            <p className="ed-lead">
              A calm, read-only public security configuration assessment platform for authorized domains — owned by{' '}
              <Link to="/owner">Earlnis Willan A. Pajo (Earlnis Pajo)</Link>.
            </p>
          </div>
          <figure className="ed-masthead__art" aria-hidden="true">
            <Artwork
              src="/assets/testerscan-feature-01-snapshot.webp"
              alt=""
              width="210"
              height="210"
              decoding="async"
            />
          </figure>
        </header>

        <div className="ed-grid">
          <aside className="ed-rail" aria-label="Platform summary">
            <div className="ed-rail__block">
              <span className="ed-rail__label">Scope</span>
              <span className="ed-rail__val">Passive · Read-Only</span>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Owner</span>
              <Link className="ed-rail__link" to="/owner">Earlnis Willan A. Pajo</Link>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Owner Portfolio</span>
              <a className="ed-rail__link" href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">earlnis.dev ↗</a>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Legal</span>
              <a className="ed-rail__link" href="/terms/">Terms of Service</a>
              <a className="ed-rail__link" href="/privacy/">Privacy Policy</a>
            </div>
          </aside>

          <div className="ed-body">
            <section className="ed-section" aria-labelledby="what-checks">
              <div className="ed-section__head">
                <span className="ed-num">01</span>
                <h2 id="what-checks">What TesterScan inspects</h2>
              </div>
              <p>
                TesterScan reviews only what a website already publishes to browsers and public resolvers. Assessments
                inspect HTTPS transport reachability, HTTP-to-HTTPS redirect chains, six core browser security headers,
                cookie and CORS posture, and public DNS records (<code>A</code>, <code>AAAA</code>, <code>NS</code>,{' '}
                <code>MX</code>, and <code>CAA</code>).
              </p>
              <p>
                It never crawls private pages, scans ports, submits forms, or runs exploit probes. Every assessment
                requires explicit domain authorization and runs inside a strict per-account authenticated workspace.
              </p>
            </section>

            <section className="ed-section" aria-labelledby="tiers-scope">
              <div className="ed-section__head">
                <span className="ed-num">02</span>
                <h2 id="tiers-scope">Free, Pro, and Max capabilities</h2>
              </div>
              <dl className="ed-ledger">
                <div className="ed-ledger__row">
                  <dt>Free (₱0)</dt>
                  <dd>Unlimited read-only snapshots (HTTPS, 6 core headers, public DNS), private per-account history, and JSON export.</dd>
                </div>
                <div className="ed-ledger__row">
                  <dt>Pro (₱58 / 30d)</dt>
                  <dd>Auto-run same-origin frontend JS &amp; redacted key exposure scan, Report-Only CSP templates across 5 platforms, dynamic AI fix prompt, and structured <code>pro.md</code> export.</dd>
                </div>
                <div className="ed-ledger__row">
                  <dt>Max (₱290 / 30d)</dt>
                  <dd>0–100 executive security score, multi-route &amp; <code>.js.map</code> source map audit, TLS &amp; SPF/DKIM/DMARC inspection, Gitleaks CI guardrails, and a 9-file remediation <code>.zip</code> bundle.</dd>
                </div>
              </dl>
            </section>

            <section className="ed-section" aria-labelledby="about-owner">
              <div className="ed-section__head">
                <span className="ed-num">03</span>
                <h2 id="about-owner">Platform ownership</h2>
              </div>
              <p>
                <strong>TesterScan.me</strong> is officially owned by <strong>Earlnis Willan A. Pajo</strong>{' '}
                (<strong>Earlnis Pajo</strong>), <strong>Owner of TesterScan.me</strong>. View the formal ownership
                record on <Link to="/owner">/owner</Link> or visit his personal portfolio at{' '}
                <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">https://earlnis.dev/</a>.
              </p>
              <div className="ed-action-strip">
                <Link className="ed-btn ed-btn--solid" to="/login">
                  Open workspace <ArrowUpRight size={15} />
                </Link>
                <Link className="ed-btn ed-btn--ghost" to="/owner">Official Owner Record</Link>
                <Link className="ed-btn ed-btn--ghost" to="/portfolio">Portfolio Directory</Link>
              </div>
            </section>
          </div>
        </div>
      </article>
    </EditorialShell>
  );
}

export function PortfolioPage() {
  return (
    <EditorialShell activePath="/portfolio">
      <article className="ed-doc">
        <header className="ed-masthead ed-masthead--split">
          <div className="ed-masthead__copy">
            <p className="ed-index">RECORD 03 · OFFICIAL PORTFOLIO</p>
            <h1>Earlnis Pajo — Portfolio</h1>
            <p className="ed-lead">
              Official cross-domain reference linking TesterScan.me to the personal portfolio of its owner,{' '}
              <strong>Earlnis Willan A. Pajo</strong>.
            </p>
          </div>
          <figure className="ed-masthead__art" aria-hidden="true">
            <Artwork
              src="/assets/testerscan-dashboard-architecture.webp"
              alt=""
              width="220"
              height="180"
              decoding="async"
            />
          </figure>
        </header>

        <div className="ed-grid">
          <aside className="ed-rail" aria-label="Portfolio reference">
            <div className="ed-rail__block">
              <span className="ed-rail__label">Portfolio Host</span>
              <a className="ed-rail__link" href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">earlnis.dev ↗</a>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Owner Name</span>
              <span className="ed-rail__val">Earlnis Willan A. Pajo</span>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Role</span>
              <span className="ed-rail__val">OWNER OF TESTERSCAN.ME</span>
            </div>
          </aside>

          <div className="ed-body">
            <section className="ed-section" aria-labelledby="portfolio-link">
              <div className="ed-section__head">
                <span className="ed-num">01</span>
                <h2 id="portfolio-link">Official personal website</h2>
              </div>
              <p>
                The official personal portfolio of <strong>Earlnis Willan A. Pajo</strong> (also known as{' '}
                <strong>Earlnis Pajo</strong>), <strong>Owner of TesterScan.me</strong>, is published at{' '}
                <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">https://earlnis.dev/</a>.
              </p>
              <p>
                On <strong>earlnis.dev</strong>, you can review his profile, About Me section, technical skills,
                published projects (including TesterScan.me), verified certificates, and direct contact links.
              </p>

              <dl className="ed-ledger">
                <div className="ed-ledger__row">
                  <dt>Portfolio URL</dt>
                  <dd>
                    <a href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">
                      https://earlnis.dev/ <ArrowUpRight size={14} className="ed-inline-arrow" />
                    </a>
                  </dd>
                </div>
                <div className="ed-ledger__row">
                  <dt>Owned Platform</dt>
                  <dd><a href={OFFICIAL_SITE_URL}>https://testerscan.me/</a></dd>
                </div>
                <div className="ed-ledger__row">
                  <dt>Ownership Record</dt>
                  <dd><Link to="/owner">https://testerscan.me/owner/</Link></dd>
                </div>
              </dl>

              <div className="ed-action-strip">
                <a className="ed-btn ed-btn--solid" href={OWNER_PORTFOLIO_URL} target="_blank" rel="noopener noreferrer">
                  Open earlnis.dev <ArrowUpRight size={15} />
                </a>
                <Link className="ed-btn ed-btn--ghost" to="/owner">Ownership record</Link>
                <Link className="ed-btn ed-btn--ghost" to="/contact">Contact</Link>
              </div>
            </section>
          </div>
        </div>
      </article>
    </EditorialShell>
  );
}
