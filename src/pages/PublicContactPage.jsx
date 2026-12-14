import React from 'react';
import { ArrowUpRight } from 'lucide-react';
import { Link } from '../lib/router';
import ContactSection from '../components/ContactSection';
import { EditorialShell } from './PublicInfoPages';

export default function PublicContactPage() {
  return (
    <EditorialShell activePath="/contact">
      <article className="ed-doc">
        <header className="ed-masthead">
          <div className="ed-masthead__copy">
            <p className="ed-index">RECORD 04 · CONTACT</p>
            <h1>Direct inquiry.</h1>
            <p className="ed-lead">
              Send a verified message to the TesterScan administrator. Contact is free for everyone and protected by
              a one-time Gmail verification code.
            </p>
          </div>
        </header>

        <div className="ed-contact-split">
          <aside className="ed-rail" aria-label="Contact details and ownership">
            <div className="ed-rail__block">
              <span className="ed-rail__label">Platform</span>
              <span className="ed-rail__val">TesterScan (testerscan.me)</span>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Official Owner</span>
              <Link className="ed-rail__link" to="/owner">Earlnis Willan A. Pajo</Link>
              <span className="ed-rail__sub">Earlnis Pajo · OWNER OF TESTERSCAN.ME</span>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Owner Portfolio</span>
              <a className="ed-rail__link" href="https://earlnis.dev/" target="_blank" rel="noopener noreferrer">
                earlnis.dev <ArrowUpRight size={12} className="ed-inline-arrow" />
              </a>
            </div>
            <div className="ed-rail__block">
              <span className="ed-rail__label">Verification Policy</span>
              <span className="ed-rail__sub">
                Your Gmail address is verified via a 6-digit one-time code before your inquiry is delivered.
              </span>
            </div>
          </aside>

          <div className="ed-contact-form-wrap">
            <ContactSection />
          </div>
        </div>
      </article>
    </EditorialShell>
  );
}
