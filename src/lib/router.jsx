import React, { createContext, useContext, useEffect, useMemo, useState, useCallback } from 'react';

const RouterContext = createContext({
  path: '/',
  navigate: () => {}
});

const KNOWN_ROUTES = new Set([
  '/',
  '/about',
  '/owner',
  '/portfolio',
  '/dashboard',
  '/history',
  '/reports',
  '/insights',
  '/plans',
  '/settings',
  '/contact',
  '/workspace/contact',
  '/login'
]);

const HASH_MAP = { '#overview': '/' };

function detectBasePath() {
  if (typeof window === 'undefined') return '';
  const rawBase = (import.meta.env.BASE_URL || '/').replace(/\/+$/, '');
  if (rawBase && rawBase !== '.') return rawBase;

  const pathname = window.location.pathname || '/';
  const clean = pathname.replace(/\/index\.html$/i, '').replace(/\/+$/, '');
  if (!clean) return '';
  if (KNOWN_ROUTES.has(clean)) return '';

  const segments = clean.split('/').filter(Boolean);
  const reportsIndex = segments.lastIndexOf('reports');
  if (reportsIndex >= 0) {
    const remaining = segments.length - reportsIndex - 1;
    const isReportRoute = remaining === 1 || (remaining === 2 && segments[segments.length - 1] === 'pro');
    if (isReportRoute) {
      const prefix = segments.slice(0, reportsIndex).join('/');
      return prefix ? `/${prefix}` : '';
    }
  }
  const last = `/${segments[segments.length - 1] || ''}`;
  if (KNOWN_ROUTES.has(last)) {
    const prefix = segments.slice(0, -1).join('/');
    return prefix ? `/${prefix}` : '';
  }
  return clean;
}

const BASE_PATH = detectBasePath();

function normalizeRoute(rawPath) {
  if (!rawPath) return '/';
  let p = String(rawPath).replace(/\\/g, '/').split('?')[0].split('#')[0];
  if (/^[a-z][a-z\d+.-]*:/i.test(p)) return '/';
  p = p.replace(/^\/+/, '/');
  if (BASE_PATH && p.startsWith(BASE_PATH)) {
    p = p.slice(BASE_PATH.length);
  }
  p = p.replace(/\/index\.html$/i, '').replace(/^\/+/, '/').replace(/\/+$/, '') || '/';
  if (!p.startsWith('/')) p = `/${p}`;
  return p;
}

function getInitialRoute() {
  if (typeof window === 'undefined') return '/';

// Restore app routes after a static host serves its 404 fallback.
  const params = new URLSearchParams(window.location.search);
  const redirected = params.get('p');
  if (redirected) {
    const target = normalizeRoute(redirected);
    params.delete('p');
    const extraQuery = params.toString();
    const nextUrl = `${BASE_PATH}${target === '/' ? '/' : target}${extraQuery ? `?${extraQuery}` : ''}`;
    window.history.replaceState(null, '', nextUrl);
    return target;
  }

  // Keep the overview hash as a shortcut to the landing page.
  const hash = window.location.hash.toLowerCase();
  if (hash && HASH_MAP[hash]) {
    const target = HASH_MAP[hash];
    const nextUrl = `${BASE_PATH}${target === '/' ? '/' : target}`;
    window.history.replaceState(null, '', nextUrl);
    return target;
  }

  return normalizeRoute(window.location.pathname);
}

const ROUTE_META = {
  '/': {
    title: 'TesterScan — Smart Website Security Assessment',
    description: 'TesterScan (testerscan.me) gives website owners a clear, read-only snapshot of HTTPS, public security headers, and DNS configuration. Owned by Earlnis Willan A. Pajo (Earlnis Pajo).',
    canonical: 'https://testerscan.me/'
  },
  '/about': {
    title: 'About TesterScan — Read-Only Website Security Assessment',
    description: 'Learn what TesterScan (testerscan.me) checks, how passive HTTPS, security header, and DNS assessments work, and about its official owner, Earlnis Willan A. Pajo (Earlnis Pajo).',
    canonical: 'https://testerscan.me/about/'
  },
  '/owner': {
    title: 'Earlnis Willan A. Pajo (Earlnis Pajo) — Official Owner of TesterScan.me',
    description: 'Official ownership record for TesterScan.me. Earlnis Willan A. Pajo, professionally known as Earlnis Pajo, is the Owner of TesterScan.me. Official portfolio: https://earlnis.dev/.',
    canonical: 'https://testerscan.me/owner/'
  },
  '/portfolio': {
    title: 'Earlnis Pajo Portfolio — Official Owner of TesterScan.me',
    description: 'Official link to the personal portfolio of Earlnis Willan A. Pajo (Earlnis Pajo), Owner of TesterScan.me, hosted at https://earlnis.dev/.',
    canonical: 'https://testerscan.me/portfolio/'
  },
  '/contact': {
    title: 'Contact TesterScan — Official Inquiries & Support',
    description: 'Contact TesterScan (testerscan.me), owned by Earlnis Willan A. Pajo (Earlnis Pajo), through our free verified email inquiry form.',
    canonical: 'https://testerscan.me/contact/'
  },
  '/dashboard': { title: 'Security Overview — TesterScan' },
  '/history': { title: 'Scan History — TesterScan' },
  '/reports': { title: 'Reports — TesterScan' },
  '/insights': { title: 'Security Insights — TesterScan' },
  '/plans': { title: 'Upgrade Plan — TesterScan' },
  '/settings': { title: 'Settings — TesterScan' },
  '/workspace/contact': { title: 'Contact Us — TesterScan' },
  '/login': { title: 'Sign in — TesterScan' }
};

function syncDocumentSeo(path) {
  if (typeof document === 'undefined') return;
  const meta = path.endsWith('/pro')
    ? { title: 'Pro Tools — TesterScan' }
    : path.startsWith('/reports/')
      ? { title: 'Assessment Report — TesterScan' }
      : (ROUTE_META[path] || ROUTE_META['/']);

  document.title = meta.title;
  const setMeta = (selector, attr, value) => {
    if (!value) return;
    const el = document.querySelector(selector);
    if (el) el.setAttribute(attr, value);
  };
  if (meta.description) {
    setMeta('meta[name="description"]', 'content', meta.description);
    setMeta('meta[property="og:description"]', 'content', meta.description);
    setMeta('meta[name="twitter:description"]', 'content', meta.description);
  }
  setMeta('meta[property="og:title"]', 'content', meta.title);
  setMeta('meta[name="twitter:title"]', 'content', meta.title);
  if (meta.canonical) {
    setMeta('link[rel="canonical"]', 'href', meta.canonical);
    setMeta('meta[property="og:url"]', 'content', meta.canonical);
  }
}

export function RouterProvider({ children }) {
  const [path, setPath] = useState(getInitialRoute);

  const navigate = useCallback((to, options = {}) => {
    const raw = String(to || '/');
    const hashIdx = raw.indexOf('#');
    const hash = hashIdx >= 0 ? raw.slice(hashIdx) : '';
    const next = normalizeRoute(raw);
    setPath((prev) => {
      if (prev === next && !hash && !options.force) return prev;
      if (typeof window !== 'undefined') {
        document.documentElement.classList.add('has-navigated');
        const fullUrl = `${BASE_PATH}${next === '/' ? '/' : next}${hash}`;
        if (options.replace) {
          window.history.replaceState(null, '', fullUrl);
        } else {
          window.history.pushState(null, '', fullUrl);
        }
        window.dispatchEvent(new CustomEvent('route-hash-change', { detail: { path: next, hash } }));
      }
      return next;
    });
  }, []);

  useEffect(() => {
    const onPopState = () => {
      document.documentElement.classList.add('has-navigated');
      setPath(normalizeRoute(window.location.pathname));
    };
    window.addEventListener('popstate', onPopState);
    return () => window.removeEventListener('popstate', onPopState);
  }, []);

  useEffect(() => {
    syncDocumentSeo(path);
    const panel = document.getElementById('shell-panel');
    if (panel) panel.scrollTop = 0;
    window.scrollTo(0, 0);
  }, [path]);

  const value = useMemo(() => ({ path, navigate, basePath: BASE_PATH }), [path, navigate]);

  return <RouterContext.Provider value={value}>{children}</RouterContext.Provider>;
}

export function useRouter() {
  return useContext(RouterContext);
}

export function Link({ to, className = '', activeClassName = 'active', exact = false, onClick, children, ...rest }) {
  const { path, navigate, basePath } = useRouter();
  const normalized = normalizeRoute(to);
  const isActive = exact || normalized === '/' ? path === normalized : path === normalized || path.startsWith(`${normalized}/`);
  const href = `${basePath}${normalized === '/' ? '/' : normalized}`;

  const handleClick = (event) => {
    if (onClick) onClick(event);
    if (
      event.defaultPrevented ||
      event.button !== 0 ||
      event.metaKey ||
      event.altKey ||
      event.ctrlKey ||
      event.shiftKey
    ) {
      return;
    }
    event.preventDefault();
    navigate(normalized);
  };

  const cls = [className, isActive ? activeClassName : ''].filter(Boolean).join(' ');

  return (
    <a href={href} className={cls} aria-current={isActive ? 'page' : undefined} onClick={handleClick} {...rest}>
      {children}
    </a>
  );
}
