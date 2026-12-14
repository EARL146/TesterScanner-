import React from 'react';
import { ArrowLeft, ExternalLink, Mail, ShieldCheck } from 'lucide-react';
import { Link, useRouter } from '../lib/router';
import Brand from '../components/Brand';
import ContactSection from '../components/ContactSection';

export default function PublicContactPage() {
  const { navigate } = useRouter();

  return (
    <div className="public-contact-page">
      <header className="public-contact-header">
        <Brand onClick={(event) => { event.preventDefault(); navigate('/'); }} />
        <Link className="public-contact-back" to="/"><ArrowLeft size={15} /> Back to site</Link>
      </header>

      <main className="public-contact-main">
        <div className="public-contact-intro">
          <span className="public-contact-kicker"><Mail size={13} /> TESTERSCAN / CONTACT</span>
          <h1>Contact TesterScan.</h1>
          <p>
            Send a verified message to the TesterScan administrator. TesterScan (<a href="https://testerscan.me/">testerscan.me</a>)
            is owned by <Link to="/owner">Earlnis Willan A. Pajo (Earlnis Pajo)</Link>, Owner of TesterScan.me.
            Contact is free for everyone.
          </p>
        </div>
        <ContactSection />
        <p className="public-contact-privacy">
          <ShieldCheck size={14} /> Your email is verified before your inquiry is delivered. Official Owner Portfolio:{' '}
          <a href="https://earlnis.dev/" target="_blank" rel="noopener noreferrer" style={{ color: '#fff', textDecoration: 'underline', textUnderlineOffset: '3px', display: 'inline-flex', alignItems: 'center', gap: '4px' }}>
            earlnis.dev <ExternalLink size={12} />
          </a>
        </p>
      </main>

      <footer className="public-contact-footer">
        <nav aria-label="Footer navigation" style={{ display: 'flex', flexWrap: 'wrap', justifyContent: 'center', gap: '12px' }}>
          <Link to="/about" style={{ color: 'inherit', textDecoration: 'none' }}>About</Link>
          <span aria-hidden="true">·</span>
          <Link to="/owner" style={{ color: 'inherit', textDecoration: 'none' }}>Owner</Link>
          <span aria-hidden="true">·</span>
          <Link to="/portfolio" style={{ color: 'inherit', textDecoration: 'none' }}>Portfolio</Link>
          <span aria-hidden="true">·</span>
          <a href="https://earlnis.dev/" target="_blank" rel="noopener noreferrer" style={{ color: 'inherit', textDecoration: 'none' }}>earlnis.dev</a>
          <span aria-hidden="true">·</span>
          <span>TesterScan · Owned by Earlnis Pajo</span>
        </nav>
      </footer>
    </div>
  );
}
