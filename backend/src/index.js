import { handleAssessment } from './assessment.js';
import {
  handleCapturePayPalOrder,
  handleCreatePayPalOrder,
  handlePayPalConfig
} from './paypal.js';

const LOCAL_ORIGINS = [
  'http://localhost:3000',
  'http://localhost:5173',
  'http://127.0.0.1:3000',
  'http://127.0.0.1:5173'
];

const SECURITY_HEADERS = {
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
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
  const headers = new Headers(response.headers);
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
  async fetch(request, env = {}) {
    const origin = request.headers.get('Origin');
    const allowLocal = isLocalWorkerRequest(request.url) || String(env.ALLOW_LOCAL_ORIGINS || '').toLowerCase() === 'true';
    const allowedOrigins = new Set([
      ...expandOriginVariants(env.ALLOWED_ORIGIN),
      ...(allowLocal ? LOCAL_ORIGINS : [])
    ]);

    const originAllowed = !origin || allowedOrigins.has(origin);
    const corsHeaders = {
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Accept',
      'Access-Control-Max-Age': '86400',
      'Vary': 'Origin'
    };

    if (origin && originAllowed) corsHeaders['Access-Control-Allow-Origin'] = origin;
    if (!origin && env.ALLOWED_ORIGIN) corsHeaders['Access-Control-Allow-Origin'] = env.ALLOWED_ORIGIN;

    if (!originAllowed) {
      return jsonResponse({ success: false, error: 'Unauthorized origin.' }, 403, corsHeaders);
    }
    if (request.method === 'OPTIONS') {
      return withSecurityHeaders(new Response(null, { status: 204, headers: corsHeaders }));
    }

    if (request.method === 'POST') {
      const contentType = (request.headers.get('Content-Type') || '').toLowerCase();
      if (!contentType.includes('application/json')) {
        return jsonResponse({ success: false, error: 'Content-Type must be application/json.' }, 415, corsHeaders);
      }
    }

    const url = new URL(request.url);
    try {
      let response;
      if (url.pathname === '/api/assess' && request.method === 'POST') {
        response = await handleAssessment(request, env, corsHeaders);
      } else if (url.pathname === '/api/paypal/config' && request.method === 'GET') {
        response = handlePayPalConfig(env, corsHeaders);
      } else if (url.pathname === '/api/paypal/create-order' && request.method === 'POST') {
        response = await handleCreatePayPalOrder(request, env, corsHeaders);
      } else if (url.pathname === '/api/paypal/capture-order' && request.method === 'POST') {
        response = await handleCapturePayPalOrder(request, env, corsHeaders);
      } else {
        return jsonResponse({ success: false, error: 'Not found.' }, 404, corsHeaders);
      }
      return withSecurityHeaders(response);
    } catch (error) {
      console.error('Unhandled TesterScan Worker error:', error instanceof Error ? error.message : error);
      return jsonResponse({ success: false, error: 'The assessment service encountered an unexpected error.' }, 500, corsHeaders);
    }
  }
};
