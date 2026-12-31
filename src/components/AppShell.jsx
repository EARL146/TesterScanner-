import Artwork from './Artwork.jsx';
import React, { useEffect, useRef, useState } from 'react';
import {
  Activity, ChevronDown, FileText, Gauge, HelpCircle, LogOut, Mail, Menu, Monitor,
  Moon, Radar, Settings2, ShieldCheck, Sparkles, Sun, X
} from 'lucide-react';
import { Link, useRouter } from '../lib/router';
import { signOutFromAccount } from '../services/securityApi';
import Brand from './Brand';
import { ChristmasOfferLink } from './ChristmasOffer';
import NewYearGreeting from './NewYearGreeting';
import { christmasOffer } from '../lib/christmas';

const navigation = [
  { label: 'Overview', path: '/dashboard', icon: Gauge },
  { label: 'New assessment', path: '/dashboard', icon: Radar },
  { label: 'Scan history', path: '/history', icon: Activity },
  { label: 'Reports', path: '/reports', icon: FileText },
  { label: 'Security insights', path: '/insights', icon: ShieldCheck },
  { label: 'Upgrade plan', path: '/plans', icon: Sparkles }
];

const APPEARANCE_KEY = 'testerscan.appearance';

function readAppearance() {
  try {
    const saved = window.localStorage.getItem(APPEARANCE_KEY);
    return ['light', 'dark', 'system'].includes(saved) ? saved : 'dark';
  } catch {
    return 'dark';
  }
}

function ProfileMenu({ user, appearance, theme = 'dark', onAppearanceChange, onSignedOut }) {
  const [imageFailed, setImageFailed] = useState(false);
  const [open, setOpen] = useState(false);
  const [isSigningOut, setIsSigningOut] = useState(false);
  const [signOutError, setSignOutError] = useState('');
  const menuRef = useRef(null);
  const { navigate } = useRouter();
  const initials = String(user?.displayName || user?.email || 'TS')
    .split(/[\s@._-]+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((part) => part[0])
    .join('')
    .toUpperCase() || 'TS';

  useEffect(() => {
    if (!open) return undefined;
    const closeOnOutsideClick = (event) => {
      if (!menuRef.current?.contains(event.target)) setOpen(false);
    };
    const closeOnEscape = (event) => {
      if (event.key === 'Escape') setOpen(false);
    };
    document.addEventListener('pointerdown', closeOnOutsideClick);
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.removeEventListener('pointerdown', closeOnOutsideClick);
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [open]);

  async function handleSignOut() {
    setSignOutError('');
    setIsSigningOut(true);
    try {
      await signOutFromAccount();
      setOpen(false);
      onSignedOut?.();
      navigate('/');
    } catch (error) {
      setSignOutError(error?.message || 'Could not sign out. Please try again.');
    } finally {
      setIsSigningOut(false);
    }
  }

  return (
    <div className="profile-menu" ref={menuRef}>
      <button
        className="topbar-profile__trigger"
        type="button"
        aria-label={user ? `Open profile menu for ${user.displayName || user.email}` : 'Open profile menu'}
        aria-expanded={open}
        aria-controls="account-profile-menu"
        onClick={() => setOpen((value) => !value)}
      >
        <span className="topbar-profile__avatar" aria-hidden="true">
          {user?.avatarUrl && !imageFailed
            ? <img src={user.avatarUrl} alt="" referrerPolicy="no-referrer" onError={() => setImageFailed(true)} />
            : <span>{initials}</span>}
        </span>
        {user && <span className="topbar-profile__copy"><b>{user.displayName || 'Account'}</b><small>{user.email}</small></span>}
      </button>

      {open && <div className="profile-menu__panel" id="account-profile-menu" data-theme={theme}>
        <div className="profile-menu__identity">
          <b>{user?.displayName || user?.email || 'TesterScan'}</b>
          {user?.email && <span>{user.email}</span>}
        </div>
        <div className="profile-menu__divider" />
        <section className="profile-menu__appearance" aria-label="Appearance settings">
          <span className="profile-menu__label">Appearance</span>
          <div className="appearance-options">
            {[
              { id: 'light', label: 'Light', Icon: Sun },
              { id: 'dark', label: 'Dark', Icon: Moon },
              { id: 'system', label: 'System', Icon: Monitor }
            ].map(({ id, label, Icon }) => <button
              key={id}
              className={`appearance-option${appearance === id ? ' is-selected' : ''}`}
              type="button"
              aria-pressed={appearance === id}
              onClick={() => onAppearanceChange(id)}
            ><Icon size={13} strokeWidth={1.85} /><span>{label}</span></button>)}
          </div>
        </section>
        {signOutError && <p className="profile-menu__error" role="alert">{signOutError}</p>}
        {user && <button className="profile-menu__action profile-menu__signout" type="button" onClick={handleSignOut} disabled={isSigningOut}>
          <LogOut size={14} strokeWidth={1.9} /><span>{isSigningOut ? 'Signing out…' : 'Sign out'}</span>
        </button>}
      </div>}
    </div>
  );
}

function MethodologyDialog({ onClose, theme }) {
  useEffect(() => {
    const previousOverflow = document.body.style.overflow;
    const closeOnEscape = (event) => {
      if (event.key === 'Escape') onClose();
    };
    document.body.style.overflow = 'hidden';
    document.addEventListener('keydown', closeOnEscape);
    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener('keydown', closeOnEscape);
    };
  }, [onClose]);

  return <div className="methodology-backdrop" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
    <section className="methodology-dialog" data-theme={theme} role="dialog" aria-modal="true" aria-labelledby="methodology-title">
      <div className="methodology-dialog__header">
        <div><span className="section-kicker">TESTERSCAN · METHODOLOGY</span><h2 id="methodology-title">Full assessment scope</h2></div>
        <button className="methodology-dialog__close" type="button" aria-label="Close methodology" onClick={onClose}><X size={19} /></button>
      </div>
      <div className="methodology-sections">
        <section><span>1</span><div><h3>What is inspected</h3><p>TesterScan sends a single read-only homepage request over HTTPS and plain HTTP (to verify upgrade redirects) and queries public DNS records (A, AAAA, NS, MX, and CAA). It checks six baseline security response headers: Content-Security-Policy, Strict-Transport-Security, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, and Permissions-Policy.</p></div></section>
        <section><span>2</span><div><h3>What is never performed</h3><p>TesterScan does not crawl site trees, brute-force paths, scan non-standard ports, submit forms, authenticate into accounts, or test exploit payloads. Private, loopback, and internal network addresses are blocked at validation and DNS resolution time.</p></div></section>
        <section><span>3</span><div><h3>Local browser storage</h3><p>Completed reports are stored exclusively in this browser’s local storage (up to 50 reports) and are not synchronized to a cloud account. You can export JSON or Markdown snapshots or clear local history at any time.</p></div></section>
        <section><span>4</span><div><h3>Authorization &amp; limits</h3><p>Only assess websites you own or have explicit permission to test. Results represent a point-in-time public configuration snapshot and are not a penetration test or guarantee of security.</p></div></section>
      </div>
      <div className="methodology-dialog__footer"><span>Read-only checks. Authorized targets only.</span><button className="methodology-dialog__confirm" type="button" onClick={onClose}>Understood</button></div>
    </section>
  </div>;
}

export function AppShell({ children, user = null, onSignedOut }) {
  const { path, navigate } = useRouter();
  const [menuOpen, setMenuOpen] = useState(false);
  const [methodologyOpen, setMethodologyOpen] = useState(false);
  const [appearance, setAppearance] = useState(readAppearance);
  const [systemTheme, setSystemTheme] = useState(() => (
    typeof window !== 'undefined' && window.matchMedia?.('(prefers-color-scheme: dark)')?.matches
      ? 'dark'
      : 'light'
  ));
  const effectiveTheme = appearance === 'system' ? systemTheme : appearance;
  useEffect(() => {
    try { window.localStorage.setItem(APPEARANCE_KEY, appearance); } catch { /* Keep the current selection for this session. */ }
  }, [appearance]);
  useEffect(() => {
    const media = window.matchMedia?.('(prefers-color-scheme: dark)');
    if (!media) return undefined;
    const updateSystemTheme = () => setSystemTheme(media.matches ? 'dark' : 'light');
    updateSystemTheme();
    if (typeof media.addEventListener === 'function') {
      media.addEventListener('change', updateSystemTheme);
      return () => media.removeEventListener('change', updateSystemTheme);
    }
    media.addListener?.(updateSystemTheme);
    return () => media.removeListener?.(updateSystemTheme);
  }, [appearance]);

  useEffect(() => {
    const previousScheme = document.documentElement.style.colorScheme;
    document.documentElement.style.colorScheme = effectiveTheme;
    return () => {
      document.documentElement.style.colorScheme = previousScheme || 'dark';
    };
  }, [effectiveTheme]);
  const isReports = path === '/reports' || path.startsWith('/reports/');
  const breadcrumbTitle = path.endsWith('/pro') ? 'Pro tools' : path.startsWith('/reports/') ? 'Report detail' : path === '/workspace/contact' ? 'Contact us' : path.replace('/', '').replace('-', ' ') || 'Overview';

  return (
    <div className="app-shell" data-theme={effectiveTheme}>
      <aside className={`app-sidebar${menuOpen ? ' is-open' : ''}`}>
        <div className="app-sidebar__brand"><Brand onClick={(event) => { event.preventDefault(); navigate('/'); }} /><button className="sidebar-close" aria-label="Close navigation" onClick={() => setMenuOpen(false)}><X size={18} /></button></div>
        <div className="workspace-switcher"><span className="workspace-switcher__icon">T</span><span><b>Personal workspace</b><small>{user?.id ? 'Private account' : 'Local browser'}</small></span><ChevronDown size={14} /></div>
        <div className="sidebar-label">WORKSPACE</div>
        <nav className="sidebar-nav" aria-label="Workspace navigation">
          {navigation.map(({ label, path: destination, icon: Icon }, index) => {
            const selected = index === 0 ? path === '/dashboard' : index === 3 ? isReports : index === 2 ? path === '/history' : index === 4 ? path === '/insights' : index === 5 ? path === '/plans' : false;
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
          <Link to="/workspace/contact" className={`sidebar-link${path === '/workspace/contact' ? ' active' : ''}`} onClick={() => setMenuOpen(false)}><Mail size={17} strokeWidth={1.8} /><span>Contact us</span></Link>
          <Link to="/settings" className={`sidebar-link${path === '/settings' ? ' active' : ''}`} onClick={() => setMenuOpen(false)}><Settings2 size={17} strokeWidth={1.8} /><span>Settings</span></Link>
        </div>
        <div className="sidebar-scope-bottom">
          <button className="sidebar-link" type="button" onClick={() => { setMethodologyOpen(true); setMenuOpen(false); }}><HelpCircle size={17} strokeWidth={1.8} /><span>Assessment scope</span></button>
        </div>
      </aside>

      {menuOpen && <button className="sidebar-backdrop" aria-label="Close navigation" onClick={() => setMenuOpen(false)} />}
      <div className="app-main">
        <header className="app-topbar">
          <button className="mobile-menu-button" aria-label="Open navigation" onClick={() => setMenuOpen(true)}><Menu size={19} /></button>
          <div className="mobile-brand"><Brand compact onClick={(event) => { event.preventDefault(); navigate('/'); }} /></div>
          <div className="topbar-breadcrumb"><span>Workspace</span><span>/</span><b>{breadcrumbTitle}</b></div>
          <div className="topbar-actions">
            {path !== '/dashboard' && (!christmasOffer || path === '/plans') && <NewYearGreeting compact />}
            {path !== '/plans' && <ChristmasOfferLink workspace />}
            <ProfileMenu key={user?.avatarUrl || user?.email || 'anonymous'} user={user} appearance={appearance} theme={effectiveTheme} onAppearanceChange={setAppearance} onSignedOut={onSignedOut} />
          </div>
        </header>
        <main className="app-content" id="app-content">{children}</main>
        <footer className="app-footer"><span><button className="footer-methodology-link" type="button" onClick={() => setMethodologyOpen(true)}>TesterScan · Methodology</button></span><span>Authorized targets only <span className="footer-separator">·</span> Reports stored in this browser <span className="footer-separator">·</span> <Link className="footer-contact-link" to="/workspace/contact">Contact Us</Link></span></footer>
      </div>
      {methodologyOpen && <MethodologyDialog theme={effectiveTheme} onClose={() => setMethodologyOpen(false)} />}
    </div>
  );
}

export function PageHeader({ eyebrow = 'WORKSPACE', title, description, action }) {
  return <div className="page-header"><div><div className="page-eyebrow">{eyebrow}</div><h1>{title}</h1>{description && <p>{description}</p>}</div>{action && <div className="page-header__action">{action}</div>}</div>;
}

export function EmptyState({ icon: Icon = Radar, title, description, action, image, imageAlt = '', className = '' }) {
  return <div className={`empty-state${image ? ' empty-state--illustrated' : ''}${className ? ` ${className}` : ''}`}>{image && <Artwork sizes="(max-width: 640px) 90vw, 360px" className="empty-state__image" src={image} alt={imageAlt} loading="eager" decoding="async" />}{!image && <span className="empty-state__icon"><Icon size={21} strokeWidth={1.7} /></span>}<h3>{title}</h3><p>{description}</p>{action}</div>;
}
