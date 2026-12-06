import React from 'react';
import { AlertTriangle, Database, ExternalLink, ShieldCheck, Trash2 } from 'lucide-react';
import { PageHeader } from '../components/AppShell';

export default function SettingsPage({ reportCount, onClearHistory }) {
  return <>
    <PageHeader eyebrow="WORKSPACE / SETTINGS" title="Settings" description="Manage local assessment data and review how TesterScan handles checks." />
    <div className="settings-stack">
      <section className="content-card settings-card"><div className="content-card__header"><div><span className="section-kicker">PRIVACY</span><h2>Assessment data</h2></div><span className="settings-card__icon"><Database size={17} /></span></div><div className="settings-row"><span><b>Saved reports</b><small>Reports are stored in this browser only and are not uploaded to an account.</small></span><strong>{reportCount}</strong></div><div className="settings-row"><span><b>Assessment request</b><small>The target domain is sent to the TesterScan assessment service to retrieve public HTTP and DNS data.</small></span><span className="settings-value">Read-only</span></div><div className="settings-row"><span><b>Data retention</b><small>Up to 50 reports are kept locally. Clear site data to remove them from this device.</small></span><span className="settings-value">Local</span></div></section>
      <section className="content-card settings-card settings-card--scope"><img className="settings-card__art" src="/assets/testerscan-scope-compass.webp" alt="" decoding="async" /><div className="content-card__header"><div><span className="section-kicker">ASSESSMENT SCOPE</span><h2>Safe checks only</h2></div><span className="settings-card__icon settings-card__icon--green"><ShieldCheck size={17} /></span></div><p className="settings-copy">Each assessment requests the target’s homepage headers and public DNS records. It does not crawl, enumerate ports, submit forms, or attempt exploits. HTTPS certificate validity is observed through a successful trusted HTTPS connection; certificate expiry and cipher details are not available in this probe.</p><a className="subtle-link" href="/#security">Read the full assessment scope <ExternalLink size={14} /></a></section>
      <section className="content-card settings-card danger-zone"><div className="content-card__header"><div><span className="section-kicker">LOCAL DATA</span><h2>Clear assessment history</h2></div><span className="settings-card__icon settings-card__icon--warning"><Trash2 size={17} /></span></div><p className="settings-copy">This removes all reports saved in this browser. Download any report you want to keep before clearing history.</p><button className="button button--danger" onClick={onClearHistory} disabled={!reportCount}><Trash2 size={15} /> Clear local history</button></section>
      <div className="settings-note"><AlertTriangle size={15} /><span>Only assess a website you own or have explicit authorization to test.</span></div>
    </div>
  </>;
}
