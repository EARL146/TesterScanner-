import React from 'react';
import { ArrowLeft, Mail, ShieldCheck } from 'lucide-react';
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
          <h1>Talk to the TesterScan team.</h1>
          <p>Send a verified message to the TesterScan administrator. Contact is free for everyone.</p>
        </div>
        <ContactSection />
        <p className="public-contact-privacy"><ShieldCheck size={14} /> Your email is verified before your inquiry is delivered.</p>
      </main>

      <footer className="public-contact-footer">TesterScan · Public contact</footer>
    </div>
  );
}
