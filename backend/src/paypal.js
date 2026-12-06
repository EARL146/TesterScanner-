const DEFAULT_PRICE_USD = '5.00';
const PAYPAL_RATE_LIMIT_MAX = 15;
const PAYPAL_RATE_LIMIT_TTL_SEC = 900;

function jsonResponse(payload, status, corsHeaders = {}) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      ...corsHeaders,
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    }
  });
}

function resolvePayPalEnv(env = {}) {
  const clientId = String(env.PAYPAL_CLIENT_ID || '').trim();
  const clientSecret = String(env.PAYPAL_CLIENT_SECRET || '').trim();
  const rawMode = String(env.PAYPAL_MODE || 'sandbox').trim().toLowerCase();
  const mode = rawMode === 'live' ? 'live' : 'sandbox';
  const rawPrice = String(env.PAYPAL_PRO_PRICE_USD || DEFAULT_PRICE_USD).trim();
  const price = /^\d+(?:\.\d{2})$/.test(rawPrice) && Number(rawPrice) >= 1 ? rawPrice : DEFAULT_PRICE_USD;
  const apiBase = mode === 'live' ? 'https://api-m.paypal.com' : 'https://api-m.sandbox.paypal.com';
  const webBase = mode === 'live' ? 'https://www.paypal.com' : 'https://www.sandbox.paypal.com';

  return {
    enabled: Boolean(clientId && clientSecret),
    clientId,
    clientSecret,
    mode,
    price,
    currency: 'USD',
    apiBase,
    webBase
  };
}

function sanitizeHost(rawHost) {
  const cleaned = String(rawHost || '').trim().toLowerCase().replace(/\.$/, '');
  if (!cleaned || cleaned.length > 253 || !/^[a-z0-9.-]+$/.test(cleaned) || cleaned.startsWith('.') || cleaned.endsWith('.')) {
    return '';
  }
  return cleaned;
}

function sanitizeCallbackUrl(rawUrl, expectedOrigin) {
  if (!rawUrl) return '';
  try {
    const parsed = new URL(String(rawUrl));
    if (!['http:', 'https:'].includes(parsed.protocol)) return '';
    if (parsed.username || parsed.password) return '';
    if (expectedOrigin && parsed.origin !== expectedOrigin) return '';
    return parsed.href;
  } catch {
    return '';
  }
}

async function checkCheckoutRateLimit(request, env) {
  const kv = env?.SCAN_LIMITS;
  if (!kv) return true;
  const clientIp = request.headers.get('cf-connecting-ip') || 'unknown-ip';
  const key = `paypal-limit:${clientIp}`;
  const count = Number.parseInt((await kv.get(key)) || '0', 10) || 0;
  if (count >= PAYPAL_RATE_LIMIT_MAX) return false;
  await kv.put(key, String(count + 1), { expirationTtl: PAYPAL_RATE_LIMIT_TTL_SEC });
  return true;
}

async function signReceiptToken(secret, payload) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const data = `${payload.host}|${payload.orderId}|${payload.paidAt}`;
  const sigBuffer = await crypto.subtle.sign('HMAC', key, encoder.encode(data));
  const hex = Array.from(new Uint8Array(sigBuffer))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
  return `v1.${hex}`;
}

async function getAccessToken({ apiBase, clientId, clientSecret }) {
  const credentials = btoa(`${clientId}:${clientSecret}`);
  const response = await fetch(`${apiBase}/v1/oauth2/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${credentials}`,
      'Content-Type': 'application/x-www-form-urlencoded',
      Accept: 'application/json'
    },
    body: 'grant_type=client_credentials',
    signal: AbortSignal.timeout(10_000)
  });

  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.access_token) {
    throw new Error('Could not authenticate with payment provider.');
  }
  return data.access_token;
}

export function handlePayPalConfig(env, corsHeaders) {
  const config = resolvePayPalEnv(env);
  return jsonResponse({
    success: true,
    enabled: config.enabled,
    mode: config.mode,
    price: config.price,
    currency: config.currency
  }, 200, corsHeaders);
}

export async function handleCreatePayPalOrder(request, env, corsHeaders) {
  const config = resolvePayPalEnv(env);
  if (!config.enabled) {
    return jsonResponse({ success: false, error: 'PayPal credentials are not configured yet.' }, 503, corsHeaders);
  }

  if (!(await checkCheckoutRateLimit(request, env))) {
    return jsonResponse({ success: false, error: 'Too many checkout requests. Please wait a few minutes and try again.' }, 429, corsHeaders);
  }

  let body = {};
  try {
    const raw = await request.text();
    if (raw.length > 4096) {
      return jsonResponse({ success: false, error: 'Request payload too large.' }, 413, corsHeaders);
    }
    body = raw ? JSON.parse(raw) : {};
  } catch {
    return jsonResponse({ success: false, error: 'Invalid JSON body.' }, 400, corsHeaders);
  }

  const host = sanitizeHost(body.host);
  if (!host || !host.includes('.')) {
    return jsonResponse({ success: false, error: 'A valid target domain is required.' }, 400, corsHeaders);
  }

  const requestOrigin = request.headers.get('Origin') || '';
  const returnUrl = sanitizeCallbackUrl(body.returnUrl, requestOrigin);
  const cancelUrl = sanitizeCallbackUrl(body.cancelUrl, requestOrigin);

  const orderPayload = {
    intent: 'CAPTURE',
    purchase_units: [
      {
        reference_id: 'testerscan-pro-pack',
        custom_id: host,
        description: `TesterScanner Pro Remediation Fix Pack (${host})`,
        amount: {
          currency_code: config.currency,
          value: config.price
        }
      }
    ]
  };

  if (returnUrl && cancelUrl) {
    orderPayload.application_context = {
      brand_name: 'TesterScanner',
      landing_page: 'NO_PREFERENCE',
      shipping_preference: 'NO_SHIPPING',
      user_action: 'PAY_NOW',
      return_url: returnUrl,
      cancel_url: cancelUrl
    };
  }

  try {
    const accessToken = await getAccessToken(config);
    const response = await fetch(`${config.apiBase}/v2/checkout/orders`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
        Accept: 'application/json'
      },
      body: JSON.stringify(orderPayload),
      signal: AbortSignal.timeout(12_000)
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.id) {
      return jsonResponse({
        success: false,
        error: 'Could not create PayPal checkout order.'
      }, 502, corsHeaders);
    }

    const approveLink = Array.isArray(data.links)
      ? data.links.find((link) => link.rel === 'approve' || link.rel === 'payer-action')?.href
      : '';
    const approveUrl = approveLink || `${config.webBase}/checkoutnow?token=${encodeURIComponent(data.id)}`;

    return jsonResponse({
      success: true,
      orderId: data.id,
      approveUrl
    }, 200, corsHeaders);
  } catch (error) {
    return jsonResponse({
      success: false,
      error: error instanceof Error ? error.message : 'PayPal order creation failed.'
    }, 502, corsHeaders);
  }
}

export async function handleCapturePayPalOrder(request, env, corsHeaders) {
  const config = resolvePayPalEnv(env);
  if (!config.enabled) {
    return jsonResponse({ success: false, error: 'PayPal credentials are not configured yet.' }, 503, corsHeaders);
  }

  if (!(await checkCheckoutRateLimit(request, env))) {
    return jsonResponse({ success: false, error: 'Too many verification requests. Please wait a few minutes and try again.' }, 429, corsHeaders);
  }

  let body = {};
  try {
    const raw = await request.text();
    if (raw.length > 2048) {
      return jsonResponse({ success: false, error: 'Request payload too large.' }, 413, corsHeaders);
    }
    body = raw ? JSON.parse(raw) : {};
  } catch {
    return jsonResponse({ success: false, error: 'Invalid JSON body.' }, 400, corsHeaders);
  }

  const orderId = String(body.orderId || '').trim();
  if (!/^[A-Z0-9]{8,36}$/i.test(orderId)) {
    return jsonResponse({ success: false, error: 'Invalid PayPal order ID.' }, 400, corsHeaders);
  }

  const requestedHost = sanitizeHost(body.host);

  try {
    const accessToken = await getAccessToken(config);
    const response = await fetch(`${config.apiBase}/v2/checkout/orders/${encodeURIComponent(orderId)}/capture`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
        Accept: 'application/json'
      },
      signal: AbortSignal.timeout(12_000)
    });

    const data = await response.json().catch(() => ({}));
    const alreadyCaptured = data?.details?.some?.((item) => item.issue === 'ORDER_ALREADY_CAPTURED');
    if ((!response.ok || data.status !== 'COMPLETED') && !alreadyCaptured) {
      return jsonResponse({
        success: false,
        error: 'Payment was not completed.'
      }, 402, corsHeaders);
    }

    const unit = data.purchase_units?.[0] || {};
    const capture = unit.payments?.captures?.[0] || {};
    const orderHost = sanitizeHost(unit.custom_id || capture.custom_id || '');

    if (orderHost && requestedHost && orderHost !== requestedHost) {
      return jsonResponse({
        success: false,
        error: 'Order domain mismatch.'
      }, 403, corsHeaders);
    }

    if (capture.amount) {
      const paidCurrency = String(capture.amount.currency_code || '').toUpperCase();
      const paidValue = Number.parseFloat(capture.amount.value);
      const expectedValue = Number.parseFloat(config.price);
      if (paidCurrency !== config.currency || !Number.isFinite(paidValue) || paidValue < expectedValue) {
        return jsonResponse({
          success: false,
          error: 'Captured payment amount did not match required price.'
        }, 402, corsHeaders);
      }
    }

    const unlockedHost = orderHost || requestedHost;
    const paidAt = capture.create_time || new Date().toISOString();
    const finalOrderId = data.id || orderId;
    const signature = await signReceiptToken(config.clientSecret, {
      host: unlockedHost,
      orderId: finalOrderId,
      paidAt
    });

    return jsonResponse({
      success: true,
      orderId: finalOrderId,
      status: 'COMPLETED',
      host: unlockedHost,
      paidAt,
      signature
    }, 200, corsHeaders);
  } catch (error) {
    return jsonResponse({
      success: false,
      error: error instanceof Error ? error.message : 'PayPal payment capture failed.'
    }, 502, corsHeaders);
  }
}
