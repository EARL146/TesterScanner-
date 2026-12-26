import { handleAssessment } from './assessment.js';
import {
  handlePromoConsent,
  handleGetAuthSession,
  handleGoogleSignIn,
  handleTikTokSignInStart,
  handleTikTokSignInCallback,
  handleRequestEmailSignInCode,
  handleVerifyEmailSignInCode,
  handleLogout
} from './auth.js';
import {
  handleContactRequestOtp,
  handleContactSend,
  handleContactVerifyOtp
} from './contact.js';
import { ContactOtpDurableObject } from './contactOtpDo.js';
import {
  expireStalePendingOrders,
  handleAdminListUnclaimedPayments,
  handleAdminResolveUnclaimedPayment,
  handleBillingConfig,
  handleClaimReference,
  handleChristmasPass,
  handleCreateOrder,
  handleOrderStatus,
  handleSmsWebhook
} from './billing.js';
import { handleMaxAudit } from './maxAudit.js';
import {
  handlePaidAiPrompt,
  handlePaidMarkdownExport,
  handlePaidMaxZipBundle
} from './paidExports.js';
import { handleSecretScan } from './secretScanner.js';
import { handleGetVisitorAnalytics, handleRecordPageView } from './analytics.js';
import { handleGetStats, handleRecordVisit } from './stats.js';
import {
  handleClearUserAssessments,
  handleGetUserAssessments,
  handleUpdateUserAssessment
} from './userAssessments.js';

export { ContactOtpDurableObject };

const LOCAL_ORIGINS = [
  'http://localhost:3000',
  'http://localhost:4173',
  'http://localhost:5173',
  'http://127.0.0.1:3000',
  'http://127.0.0.1:4173',
  'http://127.0.0.1:5173'
];

const SECURITY_HEADERS = {
  'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=()',
  'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
  'Cross-Origin-Resource-Policy': 'cross-origin'
};

function expandOriginVariants(rawOrigin) {
  if (!rawOrigin) return [];
  try {
    const parsed = new URL(String(rawOrigin).trim());
    const cleanOrigin = parsed.origin;
    const host = parsed.hostname.toLowerCase();
    if (host === 'localhost' || host === '127.0.0.1' || host.includes(':')) {
      return [cleanOrigin];
    }
    const counterpart = host.startsWith('www.')
      ? `${parsed.protocol}//${host.slice(4)}${parsed.port ? `:${parsed.port}` : ''}`
      : `${parsed.protocol}//www.${host}${parsed.port ? `:${parsed.port}` : ''}`;
    return [cleanOrigin, counterpart];
  } catch {
    return [];
  }
}

function isLocalWorkerRequest(requestUrl) {
  try {
    const { hostname } = new URL(requestUrl);
    return hostname === 'localhost' || hostname === '127.0.0.1' || hostname === '::1';
  } catch {
    return false;
  }
}

function withSecurityHeaders(response, extraHeaders = {}) {
  const cookies = typeof response.headers.getSetCookie === 'function'
    ? response.headers.getSetCookie()
    : [];
  const headers = new Headers(response.headers);
  if (cookies.length > 0) {
    headers.delete('Set-Cookie');
    for (const cookie of cookies) headers.append('Set-Cookie', cookie);
  }
  for (const [key, value] of Object.entries(SECURITY_HEADERS)) {
    if (!headers.has(key)) headers.set(key, value);
  }
  for (const [key, value] of Object.entries(extraHeaders)) {
    headers.set(key, value);
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function jsonResponse(payload, status, corsHeaders = {}) {
  return withSecurityHeaders(
    new Response(JSON.stringify(payload), {
      status,
      headers: {
        ...corsHeaders,
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
      }
    })
  );
}

export default {
  async fetch(request, env = {}, ctx = null) {
    const origin = request.headers.get('Origin');
    const allowLocal = isLocalWorkerRequest(request.url) || String(env.ALLOW_LOCAL_ORIGINS || '').toLowerCase() === 'true';
    // TikTok returns through a cross-site top-level GET; the callback handler validates its one-time state cookie.
    const isTikTokOAuthCallback = request.method === 'GET' && new URL(request.url).pathname === '/api/auth/tiktok/callback';
    const allowedOrigins = new Set([
      ...expandOriginVariants(env.ALLOWED_ORIGIN),
      ...(allowLocal ? LOCAL_ORIGINS : [])
    ]);

    const originAllowed = !origin || allowedOrigins.has(origin) || isTikTokOAuthCallback;
    const corsHeaders = {
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Accept',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin'
    };

    if (origin && originAllowed) {
      corsHeaders['Access-Control-Allow-Origin'] = origin;
      corsHeaders['Access-Control-Allow-Credentials'] = 'true';
    }
    if (!origin && env.ALLOWED_ORIGIN) corsHeaders['Access-Control-Allow-Origin'] = env.ALLOWED_ORIGIN;

    if (!originAllowed) {
      return jsonResponse({ success: false, error: 'Unauthorized origin.' }, 403, corsHeaders);
    }
    if (request.method === 'OPTIONS') {
      return withSecurityHeaders(new Response(null, { status: 204, headers: corsHeaders }));
    }

    const url = new URL(request.url);
    if (request.method === 'POST' && url.pathname !== '/api/stats/visit') {
      const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
      if (!contentType.includes('application/json')) {
        return jsonResponse({ success: false, error: 'Content-Type must be application/json.' }, 415, corsHeaders);
      }
    }

    try {
      let response;
      if (url.pathname === '/api/auth/tiktok/start' && request.method === 'GET') {
        response = await handleTikTokSignInStart(request, env);
      } else if (url.pathname === '/api/auth/tiktok/callback' && request.method === 'GET') {
        response = await handleTikTokSignInCallback(request, env, ctx);
      } else if (url.pathname === '/api/analytics/view' && request.method === 'POST') {
        response = await handleRecordPageView(request, env, corsHeaders);
      } else if (url.pathname === '/api/admin/analytics' && request.method === 'GET') {
        response = await handleGetVisitorAnalytics(request, env, corsHeaders);
      } else if (url.pathname === '/api/auth/google' && request.method === 'POST') {
        response = await handleGoogleSignIn(request, env, corsHeaders, ctx);
      } else if (url.pathname === '/api/auth/email/request-code' && request.method === 'POST') {
        response = await handleRequestEmailSignInCode(request, env, corsHeaders);
      } else if (url.pathname === '/api/auth/email/verify-code' && request.method === 'POST') {
        response = await handleVerifyEmailSignInCode(request, env, corsHeaders, ctx);
      } else if (url.pathname === '/api/auth/promo' && ['GET', 'POST'].includes(request.method)) {
        response = await handlePromoConsent(request, env, corsHeaders);
      } else if (url.pathname === '/api/auth/session' && request.method === 'GET') {
        response = await handleGetAuthSession(request, env, corsHeaders);
      } else if (url.pathname === '/api/auth/logout' && request.method === 'POST') {
        response = await handleLogout(request, env, corsHeaders);
      } else if (url.pathname === '/api/assess' && request.method === 'POST') {
        response = await handleAssessment(request, env, corsHeaders);
      } else if (url.pathname === '/api/assessments' && request.method === 'GET') {
        response = await handleGetUserAssessments(request, env, corsHeaders);
      } else if (url.pathname === '/api/assessments/update' && request.method === 'POST') {
        response = await handleUpdateUserAssessment(request, env, corsHeaders);
      } else if (url.pathname === '/api/assessments/clear' && request.method === 'POST') {
        response = await handleClearUserAssessments(request, env, corsHeaders);
      } else if (url.pathname === '/api/secret-scan' && request.method === 'POST') {
        response = await handleSecretScan(request, env, corsHeaders);
      } else if (url.pathname === '/api/max-audit' && request.method === 'POST') {
        response = await handleMaxAudit(request, env, corsHeaders);
      } else if (url.pathname === '/api/reports/ai-prompt' && request.method === 'POST') {
        response = await handlePaidAiPrompt(request, env, corsHeaders);
      } else if (url.pathname === '/api/reports/export' && request.method === 'POST') {
        response = await handlePaidMarkdownExport(request, env, corsHeaders);
      } else if (url.pathname === '/api/reports/bundle' && request.method === 'POST') {
        response = await handlePaidMaxZipBundle(request, env, corsHeaders);
      } else if (url.pathname === '/api/admin/unclaimed-payments' && request.method === 'GET') {
        response = await handleAdminListUnclaimedPayments(request, env, corsHeaders);
      } else if (url.pathname === '/api/admin/unclaimed-payments/resolve' && request.method === 'POST') {
        response = await handleAdminResolveUnclaimedPayment(request, env, corsHeaders);
      } else if (url.pathname === '/api/billing/config' && request.method === 'GET') {
        response = handleBillingConfig(env, corsHeaders);
      } else if (url.pathname === '/api/billing/christmas' && request.method === 'POST') {
        response = await handleChristmasPass(request, env, corsHeaders, ctx);
      } else if (url.pathname === '/api/create-order' && request.method === 'POST') {
        response = await handleCreateOrder(request, env, corsHeaders);
      } else if (url.pathname === '/api/sms-webhook' && request.method === 'POST') {
        response = await handleSmsWebhook(request, env, corsHeaders);
      } else if (url.pathname === '/api/order-status' && request.method === 'GET') {
        response = await handleOrderStatus(request, env, corsHeaders);
      } else if (url.pathname === '/api/claim-reference' && request.method === 'POST') {
        response = await handleClaimReference(request, env, corsHeaders);
      } else if (url.pathname === '/api/stats/visit' && request.method === 'POST') {
        response = await handleRecordVisit(request, env, corsHeaders);
      } else if (url.pathname === '/api/stats' && request.method === 'GET') {
        response = await handleGetStats(request, env, corsHeaders);
      } else if (url.pathname === '/api/contact/request-otp' && request.method === 'POST') {
        response = await handleContactRequestOtp(request, env, corsHeaders);
      } else if (url.pathname === '/api/contact/verify-otp' && request.method === 'POST') {
        response = await handleContactVerifyOtp(request, env, corsHeaders);
      } else if (url.pathname === '/api/contact/send' && request.method === 'POST') {
        response = await handleContactSend(request, env, corsHeaders);
      } else {
        return jsonResponse({ success: false, error: 'Not found.' }, 404, corsHeaders);
      }
      return withSecurityHeaders(response);
    } catch (error) {
      console.error('Unhandled TesterScan Worker error:', error instanceof Error ? error.message : error);
      return jsonResponse({ success: false, error: 'The assessment service encountered an unexpected error.' }, 500, corsHeaders);
    }
  },
  async scheduled(_event, env, ctx) {
    if (!env?.DB || typeof env.DB.prepare !== 'function') return;
    const retentionStart = new Date(Date.now() - 90 * 86_400_000).toISOString().slice(0, 10);
    ctx.waitUntil(Promise.all([
      env.DB.prepare('DELETE FROM analytics_daily_visitors WHERE day < ?').bind(retentionStart).run(),
      env.DB.prepare('DELETE FROM daily_visitors WHERE visit_date < ?').bind(retentionStart).run(),
      expireStalePendingOrders(env)
    ]));
  }
};
