import React, { useState } from 'react';
import {
  Activity, ChevronDown, HelpCircle, FileText, Gauge, Menu, Radar,
  Settings2, ShieldCheck, X
} from 'lucide-react';
import { Link, useRouter } from '../lib/router';
import Brand from './Brand';

const navigation = [
  { label: 'Overview', path: '/dashboard', icon: Gauge },
  { label: 'New assessment', path: '/dashboard', icon: Radar },
  { label: 'Scan history', path: '/history', icon: Activity },
  { label: 'Reports', path: '/reports', icon: FileText },
  { label: 'Security insights', path: '/insights', icon: ShieldCheck }
];

export function AppShell({ children }) {
  const { path, navigate } = useRouter();
  const [menuOpen, setMenuOpen] = useState(false);
  const isReports = path === '/reports' || path.startsWith('/reports/');

  return (
    <div className="app-shell">
      <aside className={`app-sidebar${menuOpen ? ' is-open' : ''}`}>
        <div className="app-sidebar__brand"><Brand onClick={(event) => { event.preventDefault(); navigate('/'); }} /><button className="sidebar-close" aria-label="Close navigation" onClick={() => setMenuOpen(false)}><X size={18} /></button></div>
        <div className="workspace-switcher"><span className="workspace-switcher__icon">T</span><span><b>Personal workspace</b><small>Local browser</small></span><ChevronDown size={14} /></div>
        <div className="sidebar-label">WORKSPACE</div>
        <nav className="sidebar-nav" aria-label="Workspace navigation">
          {navigation.map(({ label, path: destination, icon: Icon }, index) => {
            const selected = index === 0 ? path === '/dashboard' : index === 3 ? isReports : index === 2 ? path === '/history' : index === 4 ? path === '/insights' : false;
            const onClick = () => {
              setMenuOpen(false);
              if (index === 1) setTimeout(() => window.dispatchEvent(new Event('testerscan:focus-assessment')), 80);
            };
            return <Link key={`${label}-${index}`} to={destination} exact={index === 0 || index === 1} activeClassName={index === 1 ? '' : 'active'} className={`sidebar-link${selected ? ' active' : ''}`} onClick={onClick}>
              <Icon size={17} strokeWidth={1.8} /><span>{label}</span>{index === 1 && <span className="sidebar-link__plus">+</span>}
            </Link>;
          })}
        </nav>
        <div className="sidebar-bottom">
          <Link to="/settings" className={`sidebar-link${path === '/settings' ? ' active' : ''}`} onClick={() => setMenuOpen(false)}><Settings2 size={17} strokeWidth={1.8} /><span>Settings</span></Link>
          <a className="sidebar-link" href="/#security"><HelpCircle size={17} strokeWidth={1.8} /><span>Assessment scope</span></a>
        </div>
      </aside>

      {menuOpen && <button className="sidebar-backdrop" aria-label="Close navigation" onClick={() => setMenuOpen(false)} />}
      <div className="app-main">
        <header className="app-topbar">
          <button className="mobile-menu-button" aria-label="Open navigation" onClick={() => setMenuOpen(true)}><Menu size={19} /></button>
          <div className="mobile-brand"><Brand compact onClick={(event) => { event.preventDefault(); navigate('/'); }} /></div>
          <div className="topbar-breadcrumb"><span>Workspace</span><span>/</span><b>{path.startsWith('/reports/') ? 'Report detail' : path.replace('/', '').replace('-', ' ') || 'Overview'}</b></div>
          <div className="topbar-actions"><span className="topbar-status"><i /> HTTPS · DNS only</span><span className="topbar-avatar">TS</span></div>
        </header>
        <main className="app-content" id="app-content">{children}</main>
        <footer className="app-footer"><span>TesterScan checks public website configuration only.</span><span>Authorized targets only <span className="footer-separator">·</span> Reports stored in this browser</span></footer>
      </div>
    </div>
  );
}

export function PageHeader({ eyebrow = 'WORKSPACE', title, description, action }) {
  return <div className="page-header"><div><div className="page-eyebrow">{eyebrow}</div><h1>{title}</h1>{description && <p>{description}</p>}</div>{action && <div className="page-header__action">{action}</div>}</div>;
}

export function EmptyState({ icon: Icon = Radar, title, description, action, image, imageAlt = '', className = '' }) {
  return <div className={`empty-state${image ? ' empty-state--illustrated' : ''}${className ? ` ${className}` : ''}`}>{image && <img className="empty-state__image" src={image} alt={imageAlt} loading="eager" decoding="async" />}{!image && <span className="empty-state__icon"><Icon size={21} strokeWidth={1.7} /></span>}<h3>{title}</h3><p>{description}</p>{action}</div>;
}
