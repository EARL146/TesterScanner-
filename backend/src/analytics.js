import { getAuthenticatedUser } from './auth.js';
import { parseBoundedJson } from './http.js';
import { checkRateLimit } from './redisRateLimit.js';

const VISITOR_COOKIE_TTL_SECONDS = 30 * 24 * 60 * 60;
const ALLOWED_STATIC_PATHS = new Set([
  '/',
  '/about',
  '/owner',
  '/portfolio',
  '/terms',
  '/privacy',
  '/login',
  '/dashboard',
  '/history',
  '/reports',
  '/insights',
  '/plans',
  '/settings',
  '/contact',
  '/workspace/contact'
]);

function jsonResponse(payload, status, corsHeaders = {}, extraHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...corsHeaders,
      ...extraHeaders,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    }
  });
}

function visitorCookieName(request) {
  return new URL(request.url).protocol === 'https:'
    ? '__Host-testerscan_visitor'
    : 'testerscan_visitor';
}

function readVisitorId(request) {
  const expectedName = visitorCookieName(request);
  const cookieHeader = request.headers.get('Cookie') || '';
  for (const entry of cookieHeader.split(';')) {
    const separator = entry.indexOf('=');
    if (separator < 0 || entry.slice(0, separator).trim() !== expectedName) continue;
    const value = entry.slice(separator + 1).trim();
    return /^[A-Za-z0-9_-]{24,64}$/.test(value) ? value : '';
  }
  return '';
}

function createVisitorId() {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function visitorCookie(request, value) {
  const secure = new URL(request.url).protocol === 'https:';
  return `${visitorCookieName(request)}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${VISITOR_COOKIE_TTL_SECONDS}${secure ? '; Secure' : ''}`;
}

async function hashVisitorId(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function normalizedPagePath(rawPath) {
  try {
    const rawPathname = new URL(String(rawPath || ''), 'https://analytics.invalid').pathname;
    const path = rawPathname.replace(/\/+$/, '') || '/';
    if (ALLOWED_STATIC_PATHS.has(path)) return path;
    if (/^\/reports\/[^/]+\/pro$/.test(path)) return '/reports/:id/pro';
    if (/^\/reports\/[^/]+$/.test(path)) return '/reports/:id';
  } catch {
    // Reject malformed paths below.
  }
  return '';
}

function isSameSiteBrowserPost(request, corsHeaders) {
  const origin = request.headers.get('Origin');
  return Boolean(
    origin &&
    corsHeaders['Access-Control-Allow-Origin'] === origin &&
    request.headers.get('Sec-Fetch-Site') !== 'cross-site'
  );
}

function isTrustedBrowserRead(request, corsHeaders) {
  const origin = request.headers.get('Origin');
  return request.headers.get('Sec-Fetch-Site') !== 'cross-site' &&
    (!origin || corsHeaders['Access-Control-Allow-Origin'] === origin);
}

function dateRange(days) {
  const end = new Date();
  const start = new Date(Date.UTC(end.getUTCFullYear(), end.getUTCMonth(), end.getUTCDate() - days + 1));
  const dates = [];
  for (let cursor = start; cursor <= end; cursor = new Date(cursor.getTime() + 86_400_000)) {
    dates.push(cursor.toISOString().slice(0, 10));
  }
  return { startDay: dates[0], dates };
}

export async function handleRecordPageView(request, env, corsHeaders = {}) {
  if (!isSameSiteBrowserPost(request, corsHeaders)) {
    return jsonResponse({ success: false, error: 'Analytics request origin was not accepted.' }, 403, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.batch !== 'function') {
    return jsonResponse({ success: false, error: 'Visitor analytics storage is not configured.' }, 503, corsHeaders);
  }
  const ip = request.headers.get('cf-connecting-ip') || 'unknown-ip';
  if ((await checkRateLimit(env, `analytics-pageview-limit:${ip}`, 120, 60)) === false) {
    return jsonResponse({ success: false, error: 'Too many page views were recorded from this connection.' }, 429, corsHeaders);
  }

  const parsed = await parseBoundedJson(request, 512);
  if (!parsed.ok) return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  const path = normalizedPagePath(parsed.body?.path);
  if (!path) return jsonResponse({ success: false, error: 'Page path is not supported.' }, 400, corsHeaders);

  try {
    const visitorId = readVisitorId(request) || createVisitorId();
    const visitorHash = await hashVisitorId(visitorId);
    const day = new Date().toISOString().slice(0, 10);
    await env.DB.batch([
      env.DB.prepare(`
        INSERT OR IGNORE INTO analytics_daily_visitors (day, visitor_hash)
        VALUES (?, ?)
      `).bind(day, visitorHash),
      env.DB.prepare(`
        INSERT INTO analytics_daily_page_views (day, path, page_views)
        VALUES (?, ?, 1)
        ON CONFLICT(day, path) DO UPDATE SET page_views = page_views + 1
      `).bind(day, path)
    ]);

    return jsonResponse({ success: true }, 200, corsHeaders, {
      'Set-Cookie': visitorCookie(request, visitorId)
    });
  } catch (error) {
    console.error('Could not record TesterScan page view:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not record this page view.' }, 500, corsHeaders);
  }
}

export async function handleGetVisitorAnalytics(request, env, corsHeaders = {}) {
  if (!isTrustedBrowserRead(request, corsHeaders)) {
    return jsonResponse({ success: false, error: 'Analytics request origin was not accepted.' }, 403, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Visitor analytics storage is not configured.' }, 503, corsHeaders);
  }

  try {
    const user = await getAuthenticatedUser(request, env);
    const adminEmail = String(env.ADMIN_EMAIL || '').trim().toLowerCase();
    if (!user) return jsonResponse({ success: false, error: 'Sign in to view site analytics.' }, 401, corsHeaders);
    if (!adminEmail || String(user.email || '').toLowerCase() !== adminEmail) {
      return jsonResponse({ success: false, error: 'Site analytics are restricted to the administrator.' }, 403, corsHeaders);
    }

    const requestedDays = Number.parseInt(new URL(request.url).searchParams.get('days') || '7', 10);
    const days = Number.isFinite(requestedDays) ? Math.min(30, Math.max(7, requestedDays)) : 7;
    const { startDay, dates } = dateRange(days);
    const [viewRows, visitorRows, uniqueTotal, viewTotal, pageRows] = await Promise.all([
      env.DB.prepare(`
        SELECT day, SUM(page_views) AS pageViews
        FROM analytics_daily_page_views
        WHERE day >= ?
        GROUP BY day
      `).bind(startDay).all(),
      env.DB.prepare(`
        SELECT day, COUNT(*) AS uniqueVisitors
        FROM analytics_daily_visitors
        WHERE day >= ?
        GROUP BY day
      `).bind(startDay).all(),
      env.DB.prepare(`
        SELECT COUNT(DISTINCT visitor_hash) AS uniqueVisitors
        FROM analytics_daily_visitors
        WHERE day >= ?
      `).bind(startDay).first(),
      env.DB.prepare(`
        SELECT COALESCE(SUM(page_views), 0) AS pageViews
        FROM analytics_daily_page_views
        WHERE day >= ?
      `).bind(startDay).first(),
      env.DB.prepare(`
        SELECT path, SUM(page_views) AS pageViews
        FROM analytics_daily_page_views
        WHERE day >= ?
        GROUP BY path
        ORDER BY pageViews DESC
        LIMIT 8
      `).bind(startDay).all()
    ]);

    const viewsByDay = new Map((viewRows.results || []).map((row) => [row.day, Number(row.pageViews) || 0]));
    const visitorsByDay = new Map((visitorRows.results || []).map((row) => [row.day, Number(row.uniqueVisitors) || 0]));
    const daily = dates.map((date) => ({
      date,
      uniqueVisitors: visitorsByDay.get(date) || 0,
      pageViews: viewsByDay.get(date) || 0
    }));
    return jsonResponse({
      success: true,
      days,
      totals: {
        uniqueVisitors: Number(uniqueTotal?.uniqueVisitors) || 0,
        pageViews: Number(viewTotal?.pageViews) || 0
      },
      daily,
      pages: (pageRows.results || []).map((row) => ({ path: row.path, pageViews: Number(row.pageViews) || 0 }))
    }, 200, corsHeaders);
  } catch (error) {
    console.error('Could not load TesterScan visitor analytics:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not load site analytics.' }, 500, corsHeaders);
  }
}
