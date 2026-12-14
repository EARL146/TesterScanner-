import React, { createContext, useContext, useEffect, useMemo, useState, useCallback } from 'react';

const RouterContext = createContext({
  path: '/',
  navigate: () => {}
});

const KNOWN_ROUTES = new Set([
  '/',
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

const ROUTE_TITLES = {
  '/': 'TesterScan — Smart Website Security Assessment',
  '/dashboard': 'Security Overview — TesterScan',
  '/history': 'Scan History — TesterScan',
  '/reports': 'Reports — TesterScan',
  '/insights': 'Security Insights — TesterScan',
  '/plans': 'Upgrade Plan — TesterScan',
  '/settings': 'Settings — TesterScan',
  '/contact': 'Contact Us — TesterScan',
  '/workspace/contact': 'Contact Us — TesterScan',
  '/login': 'Sign in — TesterScan'
};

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
    document.title = path.endsWith('/pro') ? 'Pro Tools — TesterScan' : path.startsWith('/reports/') ? 'Assessment Report — TesterScan' : (ROUTE_TITLES[path] || ROUTE_TITLES['/']);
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
