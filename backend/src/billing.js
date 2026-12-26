import { getAuthenticatedUser, isTrustedBrowserRequest } from './auth.js';
import { christmasOfferActive, withChristmasPass } from './christmas.js';
import { verifyChristmasCode } from './christmasCode.js';
import { CHRISTMAS_CAMPAIGN_YEAR, PASS_DAYS } from '../../shared/christmas.js';
import { parseBoundedJson } from './http.js';
import { checkRateLimit, hasRateLimitStore } from './redisRateLimit.js';

const RESEND_API_URL = 'https://api.resend.com/emails';
const DEFAULT_PAYMENT_MAIL_FROM = 'TesterScan <noreply@testerscan.me>';
const PENDING_WINDOW_MINUTES = 30;
const PLAN_DURATION_DAYS = 30;

export const QR_PLANS = {
  pro: {
    id: 'pro',
    name: 'Pro',
    basePhp: 58,
    usdApprox: '1.00',
    features: [
      'Passive frontend JavaScript API inventory & redacted secret exposure scan',
      'Findings-specific Report-Only CSP configs for Cloudflare, Apache/WordPress, Nginx, Vercel, and Netlify',
      'Observed headers & DNS baseline tables, priority matrix, and verification/rollback checklist',
      'Downloadable pro.md remediation report and dynamic copy-ready AI fix prompt'
    ]
  },
  max: {
    id: 'max',
    name: 'Max',
    basePhp: 290,
    usdApprox: '5.00',
    features: [
      'Executive Summary & Security Score (0–100) with top 3 priority actions',
      'Passive JavaScript bundle, multi-route (/login, /api, /robots.txt, /sitemap.xml), and .js.map source map audit',
      'Full TLS/SSL audit and DNS Email Spoofing audit (SPF, DKIM, DMARC) with remediation templates',
      'CI/CD Gitleaks guardrails, verify-headers.sh script, and downloadable .zip remediation bundle'
    ]
  }
};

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

function constantTimeEqual(left, right) {
  const a = String(left || '');
  const b = String(right || '');
  let diff = a.length ^ b.length;
  const len = Math.max(a.length, b.length);
  for (let i = 0; i < len; i += 1) {
    diff |= (a.charCodeAt(i) || 0) ^ (b.charCodeAt(i) || 0);
  }
  return diff === 0;
}

function getOrderSigningSecret(env) {
  return String(env?.WEBHOOK_SECRET || env?.OTP_PEPPER || '').trim();
}

async function signOrderToken(env, { orderId, email, plan }) {
  const secret = getOrderSigningSecret(env);
  if (!secret) return null;
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const message = `testerscan-qr-order|${orderId}|${String(email || '').toLowerCase()}|${plan}`;
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(message));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
}

async function verifyOrderToken(env, token, { orderId, email, plan }) {
  const provided = String(token || '').trim().toLowerCase();
  if (!/^[a-f0-9]{64}$/.test(provided)) return false;
  const expected = await signOrderToken(env, { orderId, email, plan });
  if (!expected) return false;
  return constantTimeEqual(provided, expected);
}

async function computeHmacSha256Hex(secret, rawBody) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(rawBody));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
}

export async function expireStalePendingOrders(env) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') return 0;
  try {
    const result = await env.DB.prepare(`
      UPDATE payment_orders
      SET status = 'expired'
      WHERE status = 'pending'
        AND created_at < datetime('now', '-30 minutes')
    `).run();
    return Number(result?.meta?.changes || 0);
  } catch {
    return 0;
  }
}

function normalizeEmail(value) {
  const email = String(value || '').trim().toLowerCase();
  if (!email || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return '';
  return email;
}

function normalizePlan(value) {
  const plan = String(value || '').trim().toLowerCase();
  return plan === 'pro' || plan === 'max' ? plan : '';
}

function normalizeReferenceNo(value) {
  const cleaned = String(value || '')
    .trim()
    .replace(/[.,;:\s]+$/g, '')
    .replace(/^#+/, '');
  if (!/^[A-Za-z0-9-]{4,64}$/.test(cleaned)) return '';
  return cleaned;
}

function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatPhp(amount) {
  const numeric = Number(amount);
  if (!Number.isFinite(numeric)) return '₱0.00';
  return `₱${numeric.toLocaleString('en-PH', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
}

function randomInt(maxExclusive) {
  if (maxExclusive <= 1) return 0;
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / maxExclusive) * maxExclusive;
  do {
    crypto.getRandomValues(buf);
  } while (buf[0] >= limit);
  return buf[0] % maxExclusive;
}

function parseSqlDateUtc(value) {
  if (!value) return null;
  const raw = String(value).trim();
  if (!raw) return null;
  const iso = raw.includes('T') ? raw : `${raw.replace(' ', 'T')}Z`;
  const parsed = new Date(iso);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function formatExpirationLabel(value) {
  const parsed = parseSqlDateUtc(value);
  if (!parsed) return '30 days from activation';
  return new Intl.DateTimeFormat('en-US', {
    dateStyle: 'long',
    timeStyle: 'short',
    timeZone: 'UTC'
  }).format(parsed) + ' UTC';
}

export function parsePaymentSms({ sender, message }) {
  const cleanSender = String(sender || '').trim();
  const providerMatch = /^(gcash|maya)$/i.exec(cleanSender);
  if (!providerMatch) {
    return { ok: false, reason: 'unsupported_sender' };
  }
  const provider = providerMatch[1].toLowerCase() === 'maya' ? 'Maya' : 'GCash';

  const body = String(message || '').replace(/\r\n?/g, ' ').replace(/\s+/g, ' ').trim();
  if (!body) {
    return { ok: false, reason: 'empty_message' };
  }

  // Avoid treating outgoing "You have sent PHP ..." transfers as incoming payments.
  const hasIncomingVerb = /\b(?:received|credited|sent you|paid you|transfer from|payment from)\b/i.test(body);
  const hasOutgoingVerb = /\b(?:you have sent|you sent|you paid|successfully paid|deducted)\b/i.test(body);
  if (hasOutgoingVerb && !hasIncomingVerb) {
    return { ok: false, reason: 'outgoing_transfer' };
  }

  // Prefer the amount directly attached to the incoming verb so we never capture "Your new balance is PHP ...".
  let amountMatch = /(?:received|credited|sent you|paid you)\s+(?:PHP|Php|₱)\s*([\d,]+(?:\.\d{1,2})?)/i.exec(body);
  if (!amountMatch) {
    const beforeBalance = body.split(/\b(?:new\s+balance|current\s+balance|remaining\s+balance|balance\s+is)\b/i)[0] || body;
    amountMatch = /(?:PHP|Php|₱)\s*([\d,]+(?:\.\d{1,2})?)/i.exec(beforeBalance);
  }
  if (!amountMatch) {
    return { ok: false, reason: 'amount_not_found' };
  }

  const parsedAmount = Number(String(amountMatch[1]).replace(/,/g, ''));
  if (!Number.isFinite(parsedAmount) || parsedAmount <= 0) {
    return { ok: false, reason: 'invalid_amount' };
  }

  const refMatch = /(?:ref(?:erence)?\.?\s*(?:no\.?|number|#)?)\s*:?\s*([A-Za-z0-9][A-Za-z0-9-]{3,63})/i.exec(body);
  const referenceNo = normalizeReferenceNo(refMatch ? refMatch[1] : '');
  if (!referenceNo) {
    return { ok: false, reason: 'reference_not_found' };
  }

  return {
    ok: true,
    provider,
    amount: Number(parsedAmount.toFixed(2)),
    referenceNo
  };
}

function resolveEmailSiteOrigin(env) {
  const candidate = String(env?.PUBLIC_SITE_URL || env?.ALLOWED_ORIGIN || 'https://testerscan.me').trim().replace(/\/+$/, '');
  try {
    const parsed = new URL(candidate);
    if (parsed.hostname.toLowerCase().startsWith('staging.')) {
      return 'https://testerscan.me';
    }
    return parsed.origin;
  } catch {
    return 'https://testerscan.me';
  }
}

async function sendPaymentConfirmationEmail(env, { email, plan, amount, referenceNo, planExpiresAt }) {
  const apiKey = String(env?.RESEND_API_KEY || env?.MAIL_API_KEY || '').trim();
  if (!apiKey) return { sent: false, reason: 'missing_api_key' };

  const planInfo = QR_PLANS[plan] || QR_PLANS.pro;
  const from = String(env?.PAYMENT_MAIL_FROM || DEFAULT_PAYMENT_MAIL_FROM).trim() || DEFAULT_PAYMENT_MAIL_FROM;
  const siteOrigin = resolveEmailSiteOrigin(env);
  const logoUrl = `${siteOrigin}/assets/testerscan-email-logo.png`;
  const workspaceLoginUrl = `${siteOrigin}/login`;
  const expiresLabel = formatExpirationLabel(planExpiresAt);
  const amountText = formatPhp(amount);
  const featuresHtml = planInfo.features
    .map((item) => `<tr><td style="padding:0 8px 9px 0;vertical-align:top;color:#ffffff;font-size:13px;font-weight:700;">&#10003;</td><td style="padding:0 0 9px 0;color:#cfd4d7;font-size:13px;line-height:1.55;">${escapeHtml(item)}</td></tr>`)
    .join('');
  const featuresText = planInfo.features.map((item) => `- ${item}`).join('\n');

  const html = `
    <div style="margin:0;padding:32px 16px;background:#070809;font-family:Inter,'Segoe UI',Arial,sans-serif;color:#f5f6f7;">
      <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:560px;margin:0 auto;background:#111315;border:1px solid #262a2e;border-radius:16px;overflow:hidden;">
        <tr>
          <td style="padding:24px 26px 20px;border-bottom:1px solid #22262a;background:#0c0d0f;">
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%">
              <tr>
                <td style="vertical-align:middle;">
                  <table role="presentation" cellpadding="0" cellspacing="0">
                    <tr>
                      <td style="padding-right:12px;vertical-align:middle;">
                        <img src="${escapeHtml(logoUrl)}" width="40" height="40" alt="TesterScan" style="display:block;width:40px;height:40px;border-radius:10px;border:1px solid #2c3136;background:#000000;" />
                      </td>
                      <td style="vertical-align:middle;">
                        <div style="font-size:17px;font-weight:700;letter-spacing:-0.02em;color:#ffffff;line-height:1.15;">TesterScan</div>
                        <div style="font-size:11px;color:#8c9398;letter-spacing:0.06em;text-transform:uppercase;margin-top:2px;">Web Security Assessment</div>
                      </td>
                    </tr>
                  </table>
                </td>
                <td align="right" style="vertical-align:middle;">
                  <span style="display:inline-block;padding:5px 10px;border-radius:999px;background:#18261e;border:1px solid #2c4a39;color:#7ee2a8;font-size:10px;font-weight:700;letter-spacing:0.09em;text-transform:uppercase;">Paid &amp; Active</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:26px;">
            <h1 style="margin:0 0 10px;font-size:23px;line-height:1.25;color:#ffffff;letter-spacing:-0.02em;">Thanks for your payment — TesterScan ${escapeHtml(planInfo.name)} is unlocked</h1>
            <p style="margin:0 0 20px;font-size:14px;line-height:1.65;color:#b8bfc4;">Your payment has been verified automatically and your <strong style="color:#ffffff;">TesterScan ${escapeHtml(planInfo.name)}</strong> access is now active for 30 days.</p>

            <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="margin:0 0 22px;background:#0a0b0d;border:1px solid #23272b;border-radius:12px;">
              <tr>
                <td style="padding:14px 16px;">
                  <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="font-size:13px;line-height:1.7;">
                    <tr><td style="color:#8d959b;padding:2px 0;">Plan</td><td align="right" style="color:#ffffff;font-weight:600;padding:2px 0;">TesterScan ${escapeHtml(planInfo.name)} (${PLAN_DURATION_DAYS} days)</td></tr>
                    <tr><td style="color:#8d959b;padding:2px 0;">Amount paid</td><td align="right" style="color:#ffffff;font-weight:600;padding:2px 0;">${escapeHtml(amountText)}</td></tr>
                    <tr><td style="color:#8d959b;padding:2px 0;">Reference No.</td><td align="right" style="color:#ffffff;font-family:Consolas,monospace;font-weight:600;padding:2px 0;">${escapeHtml(referenceNo)}</td></tr>
                    <tr><td style="color:#8d959b;padding:2px 0;">Active until</td><td align="right" style="color:#d6dce0;padding:2px 0;">${escapeHtml(expiresLabel)}</td></tr>
                  </table>
                </td>
              </tr>
            </table>

            <div style="margin:0 0 10px;font-size:11px;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;color:#939ba1;">Unlocked ${escapeHtml(planInfo.name)} Features</div>
            <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="margin:0 0 22px;">
              ${featuresHtml}
            </table>

            <table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 0 20px;">
              <tr>
                <td style="border-radius:10px;background:#ffffff;">
                  <a href="${escapeHtml(workspaceLoginUrl)}" style="display:inline-block;padding:12px 20px;font-size:13.5px;font-weight:700;color:#08090a;text-decoration:none;">Sign in to TesterScan Workspace &rarr;</a>
                </td>
              </tr>
            </table>

            <p style="margin:0;padding-top:16px;border-top:1px solid #22262a;font-size:12px;line-height:1.6;color:#838a90;">
              Sign in at <a href="${escapeHtml(workspaceLoginUrl)}" style="color:#ffffff;text-decoration:underline;">${escapeHtml(siteOrigin.replace(/^https?:\/\//, ''))}/login</a> using <strong style="color:#d6dce0;">${escapeHtml(email)}</strong> to access your unlocked reports.
            </p>
          </td>
        </tr>
      </table>
    </div>
  `.trim();

  const text = [
    `TesterScan ${planInfo.name} is now active!`,
    '',
    `Plan: TesterScan ${planInfo.name} (${PLAN_DURATION_DAYS} days)`,
    `Amount paid: ${amountText}`,
    `Reference No.: ${referenceNo}`,
    `Active until: ${expiresLabel}`,
    '',
    `Unlocked ${planInfo.name} Features:`,
    featuresText,
    '',
    `Sign in at ${workspaceLoginUrl} with ${email} to access your unlocked tools.`
  ].join('\n');

  try {
    const response = await fetch(RESEND_API_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'Idempotency-Key': `testerscan-payment-${referenceNo}`
      },
      body: JSON.stringify({
        from,
        to: [email],
        subject: `TesterScan ${planInfo.name} Unlocked — Ref. ${referenceNo}`,
        html,
        text
      }),
      signal: AbortSignal.timeout(10_000)
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data?.id) {
      return { sent: false, reason: `resend_http_${response.status}` };
    }
    return { sent: true, id: data.id };
  } catch (error) {
    console.error('Payment confirmation email failed:', error instanceof Error ? error.message : 'network error');
    return { sent: false, reason: 'network_error' };
  }
}

async function upgradeUserPlan(env, { email, plan }) {
  const newUserId = crypto.randomUUID();
  await env.DB.prepare(`
    INSERT INTO users (id, email, email_verified, plan, plan_expires_at, created_at, updated_at)
    VALUES (?, ?, 0, ?, datetime('now', '+30 days'), CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
    ON CONFLICT(email) DO UPDATE SET
      plan = CASE
        WHEN users.plan = 'max' AND excluded.plan = 'pro' AND users.plan_expires_at > datetime('now')
          THEN 'max'
        ELSE excluded.plan
      END,
      plan_expires_at = datetime('now', '+30 days'),
      updated_at = CURRENT_TIMESTAMP
  `).bind(newUserId, email, plan).run();

  const updated = await env.DB.prepare(`
    SELECT plan, plan_expires_at AS planExpiresAt
    FROM users
    WHERE email = ?
    LIMIT 1
  `).bind(email).first();

  const fallbackExpiry = new Date(Date.now() + PLAN_DURATION_DAYS * 86_400_000).toISOString();
  return {
    plan: updated?.plan || plan,
    planExpiresAt: updated?.planExpiresAt || fallbackExpiry
  };
}

export function handleBillingConfig(env, corsHeaders = {}) {
  const enabled = Boolean(env?.DB && typeof env.DB.prepare === 'function');
  const christmas = enabled && christmasOfferActive(env);
  const subscriptionPlans = {
    pro: {
      enabled,
      price: christmas ? '0' : String(QR_PLANS.pro.basePhp),
      usdPrice: christmas ? '0.00' : QR_PLANS.pro.usdApprox,
      currency: 'PHP',
      interval: 'month',
      reason: enabled ? null : 'database_unavailable'
    },
    max: {
      enabled,
      price: christmas ? '0' : String(QR_PLANS.max.basePhp),
      usdPrice: christmas ? '0.00' : QR_PLANS.max.usdApprox,
      currency: 'PHP',
      interval: 'month',
      reason: enabled ? null : 'database_unavailable'
    }
  };

  return jsonResponse({
    success: true,
    enabled,
    provider: christmas ? 'christmas' : enabled ? 'qrph' : null,
    mode: enabled ? 'live' : 'unavailable',
    price: subscriptionPlans.max.price,
    currency: 'PHP',
    qrUrl: '/qr/payment-qr.png',
    mayaQrUrl: '/qr/maya-qr.png',
    subscriptionPlans
  }, 200, corsHeaders);
}

export async function handleCreateOrder(request, env, corsHeaders = {}) {
  // A stale browser tab must not create a paid QR order while the offer is free.
  if (christmasOfferActive(env)) {
    return jsonResponse({ success: false, error: 'Pro and Max are free this Christmas. Refresh Plans to claim your pass without payment.' }, 409, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Payment storage is not configured yet.' }, 503, corsHeaders);
  }

  if (hasRateLimitStore(env)) {
    const ip = request.headers.get('cf-connecting-ip') || 'unknown-ip';
    const allowed = await checkRateLimit(env, `qr-order-limit:${ip}`, 20, 900);
    if (allowed === false) {
      return jsonResponse({ success: false, error: 'Too many checkout requests. Please wait a few minutes and try again.' }, 429, corsHeaders);
    }
  }

  const parsed = await parseBoundedJson(request, 2_048, 'Checkout request is too large.');
  if (!parsed.ok) {
    return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  }

  const plan = normalizePlan(parsed.body?.plan);
  if (!plan) {
    return jsonResponse({ success: false, error: "Choose either the 'pro' or 'max' plan." }, 400, corsHeaders);
  }

  let email = normalizeEmail(parsed.body?.email);
  if (!email) {
    const authUser = await getAuthenticatedUser(request, env).catch(() => null);
    email = normalizeEmail(authUser?.email);
  }
  if (!email) {
    return jsonResponse({ success: false, error: 'Please enter a valid email address for your receipt and access.' }, 400, corsHeaders);
  }

  const basePhp = QR_PLANS[plan].basePhp;

  try {
    await expireStalePendingOrders(env);
    const activePending = await env.DB.prepare(`
      SELECT exact_amount AS exactAmount
      FROM payment_orders
      WHERE status = 'pending'
        AND created_at >= datetime('now', '-30 minutes')
    `).all();

    const usedAmounts = new Set(
      (activePending?.results || [])
        .map((row) => Math.round(Number(row.exactAmount) * 100))
        .filter((cents) => Number.isFinite(cents))
    );

    const availableCentavos = [];
    for (let centavos = 1; centavos <= 99; centavos += 1) {
      const candidateCents = basePhp * 100 + centavos;
      if (!usedAmounts.has(candidateCents)) {
        availableCentavos.push(centavos);
      }
    }

    if (availableCentavos.length === 0) {
      return jsonResponse({
        success: false,
        error: 'Checkout queue is momentarily full. Please try again in a minute.'
      }, 409, corsHeaders);
    }

    const pickedCentavos = availableCentavos[randomInt(availableCentavos.length)];
    const exactAmount = Number((basePhp + pickedCentavos / 100).toFixed(2));

    const inserted = await env.DB.prepare(`
      INSERT INTO payment_orders (user_email, plan, exact_amount, status)
      VALUES (?, ?, ?, 'pending')
    `).bind(email, plan, exactAmount).run();

    const orderId = Number(inserted?.meta?.last_row_id);
    if (!Number.isInteger(orderId) || orderId <= 0) {
      throw new Error('Order insert did not return a valid ID.');
    }

    const orderToken = await signOrderToken(env, { orderId, email, plan });

    return jsonResponse({
      success: true,
      orderId,
      orderToken,
      plan,
      email,
      baseAmount: basePhp,
      exactAmount,
      formattedAmount: exactAmount.toFixed(2),
      currency: 'PHP',
      qrUrl: '/qr/payment-qr.png',
      mayaQrUrl: '/qr/maya-qr.png',
      expiresInMinutes: PENDING_WINDOW_MINUTES
    }, 200, corsHeaders);
  } catch (error) {
    console.error('Could not create QR payment order:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not create your payment order. Please try again.' }, 500, corsHeaders);
  }
}

export async function handleSmsWebhook(request, env, corsHeaders = {}) {
  const expectedSecret = String(env?.WEBHOOK_SECRET || '').trim();
  const providedSecret = String(request.headers.get('X-Webhook-Secret') || '').trim();
  const providedSignature = String(request.headers.get('X-Webhook-Signature') || '').trim();

  if (!expectedSecret) {
    return jsonResponse({ success: false, error: 'Unauthorized webhook request.' }, 401, corsHeaders);
  }

  let rawText = '';
  try {
    rawText = await request.text();
  } catch {
    return jsonResponse({ success: false, error: 'Could not read webhook body.' }, 400, corsHeaders);
  }
  if (rawText.length > 8_192) {
    return jsonResponse({ success: false, error: 'Webhook payload is too large.' }, 413, corsHeaders);
  }

  let authorized = false;
  if (providedSecret && constantTimeEqual(providedSecret, expectedSecret)) {
    authorized = true;
  } else if (providedSignature) {
    const cleanSig = providedSignature.replace(/^sha256=/i, '').trim().toLowerCase();
    if (/^[a-f0-9]{64}$/.test(cleanSig)) {
      const expectedSig = await computeHmacSha256Hex(expectedSecret, rawText);
      authorized = constantTimeEqual(cleanSig, expectedSig);
    }
  }

  if (!authorized) {
    return jsonResponse({ success: false, error: 'Unauthorized webhook request.' }, 401, corsHeaders);
  }

  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Payment storage is not configured yet.' }, 503, corsHeaders);
  }

  let body;
  try {
    body = JSON.parse(rawText || '{}');
  } catch {
    return jsonResponse({ success: false, error: 'Request body must be valid JSON.' }, 400, corsHeaders);
  }
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return jsonResponse({ success: false, error: 'Request body must be a JSON object.' }, 400, corsHeaders);
  }

  const sms = parsePaymentSms({
    sender: body?.sender,
    message: body?.message
  });

  if (!sms.ok) {
    return jsonResponse({
      success: true,
      ignored: true,
      reason: sms.reason
    }, 200, corsHeaders);
  }

  try {
    await expireStalePendingOrders(env);
    // Idempotency: if this payment reference was already applied to an order, acknowledge cleanly.
    const existingOrder = await env.DB.prepare(`
      SELECT id, plan, user_email AS userEmail, exact_amount AS exactAmount
      FROM payment_orders
      WHERE UPPER(reference_no) = UPPER(?)
      LIMIT 1
    `).bind(sms.referenceNo).first();

    if (existingOrder) {
      return jsonResponse({
        success: true,
        matched: true,
        duplicate: true,
        orderId: existingOrder.id,
        plan: existingOrder.plan,
        referenceNo: sms.referenceNo
      }, 200, corsHeaders);
    }

    // Match the latest pending order with this exact amount within the last 30 minutes.
    const pendingOrder = await env.DB.prepare(`
      SELECT id, user_email AS userEmail, plan, exact_amount AS exactAmount
      FROM payment_orders
      WHERE status = 'pending'
        AND ROUND(exact_amount, 2) = ?
        AND created_at >= datetime('now', '-30 minutes')
      ORDER BY created_at DESC, id DESC
      LIMIT 1
    `).bind(sms.amount).first();

    if (!pendingOrder) {
      await env.DB.prepare(`
        INSERT OR IGNORE INTO unclaimed_payments (amount, reference_no)
        VALUES (?, ?)
      `).bind(sms.amount, sms.referenceNo).run();

      return jsonResponse({
        success: true,
        matched: false,
        unclaimed: true,
        provider: sms.provider,
        amount: sms.amount,
        referenceNo: sms.referenceNo
      }, 200, corsHeaders);
    }

    const updated = await env.DB.prepare(`
      UPDATE payment_orders
      SET status = 'paid', reference_no = ?
      WHERE id = ? AND status = 'pending'
    `).bind(sms.referenceNo, pendingOrder.id).run();

    if (Number(updated?.meta?.changes || 0) !== 1) {
      return jsonResponse({
        success: true,
        matched: false,
        reason: 'order_already_processed'
      }, 200, corsHeaders);
    }

    const upgraded = await upgradeUserPlan(env, {
      email: pendingOrder.userEmail,
      plan: pendingOrder.plan
    });

    const emailResult = await sendPaymentConfirmationEmail(env, {
      email: pendingOrder.userEmail,
      plan: pendingOrder.plan,
      amount: sms.amount,
      referenceNo: sms.referenceNo,
      planExpiresAt: upgraded.planExpiresAt
    });

    return jsonResponse({
      success: true,
      matched: true,
      provider: sms.provider,
      orderId: pendingOrder.id,
      plan: upgraded.plan,
      referenceNo: sms.referenceNo,
      planExpiresAt: upgraded.planExpiresAt,
      emailSent: emailResult.sent
    }, 200, corsHeaders);
  } catch (error) {
    console.error('SMS webhook processing error:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not process payment webhook.' }, 500, corsHeaders);
  }
}

export async function handleOrderStatus(request, env, corsHeaders = {}) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Payment storage is not configured yet.' }, 503, corsHeaders);
  }

  const url = new URL(request.url);
  const rawOrderId = String(url.searchParams.get('orderId') || '').trim();
  const orderId = Number.parseInt(rawOrderId, 10);
  if (!/^\d+$/.test(rawOrderId) || !Number.isInteger(orderId) || orderId <= 0) {
    return jsonResponse({ success: false, error: 'A valid orderId query parameter is required.' }, 400, corsHeaders);
  }

  try {
    await expireStalePendingOrders(env);
    const order = await env.DB.prepare(`
      SELECT
        po.id,
        po.user_email AS userEmail,
        po.plan,
        po.exact_amount AS exactAmount,
        po.reference_no AS referenceNo,
        po.status,
        po.created_at AS createdAt,
        CASE
          WHEN po.status = 'pending' AND po.created_at < datetime('now', '-30 minutes') THEN 1
          ELSE 0
        END AS isExpired,
        u.plan_expires_at AS planExpiresAt
      FROM payment_orders po
      LEFT JOIN users u ON u.email = po.user_email
      WHERE po.id = ?
      LIMIT 1
    `).bind(orderId).first();

    if (!order) {
      return jsonResponse({ success: false, error: 'Order not found.' }, 404, corsHeaders);
    }

    const status = order.status === 'paid'
      ? 'paid'
      : Number(order.isExpired) === 1
        ? 'expired'
        : order.status;

    const providedToken = String(url.searchParams.get('token') || '').trim();
    const authUser = await getAuthenticatedUser(request, env).catch(() => null);
    const isOwnerSession = Boolean(
      authUser?.email && String(authUser.email).toLowerCase() === String(order.userEmail || '').toLowerCase()
    );
    const hasSigningSecret = Boolean(getOrderSigningSecret(env));
    const authorizedDetails = isOwnerSession ||
      (!hasSigningSecret) ||
      (await verifyOrderToken(env, providedToken, {
        orderId: order.id,
        email: order.userEmail,
        plan: order.plan
      }));

    if (!authorizedDetails) {
      return jsonResponse({
        success: true,
        orderId: order.id,
        status
      }, 200, corsHeaders);
    }

    return jsonResponse({
      success: true,
      orderId: order.id,
      status,
      plan: order.plan,
      exactAmount: Number(Number(order.exactAmount).toFixed(2)),
      referenceNo: order.referenceNo || null,
      planExpiresAt: status === 'paid' ? (order.planExpiresAt || null) : null
    }, 200, corsHeaders);
  } catch (error) {
    console.error('Order status query error:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not check order status.' }, 500, corsHeaders);
  }
}

export async function handleClaimReference(request, env, corsHeaders = {}) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Payment storage is not configured yet.' }, 503, corsHeaders);
  }

  if (hasRateLimitStore(env)) {
    const ip = request.headers.get('cf-connecting-ip') || 'unknown-ip';
    const allowed = await checkRateLimit(env, `qr-claim-limit:${ip}`, 15, 900);
    if (allowed === false) {
      return jsonResponse({ success: false, error: 'Too many reference claim attempts. Please wait a few minutes and try again.' }, 429, corsHeaders);
    }
  }

  const parsed = await parseBoundedJson(request, 2_048, 'Claim request is too large.');
  if (!parsed.ok) {
    return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  }

  const rawOrderId = String(parsed.body?.orderId ?? '').trim();
  const orderId = Number.parseInt(rawOrderId, 10);
  const referenceNo = normalizeReferenceNo(parsed.body?.referenceNo);
  const orderToken = String(parsed.body?.orderToken || '').trim();

  if (!/^\d+$/.test(rawOrderId) || !Number.isInteger(orderId) || orderId <= 0) {
    return jsonResponse({ success: false, error: 'A valid order ID is required.' }, 400, corsHeaders);
  }
  if (!referenceNo) {
    return jsonResponse({ success: false, error: 'Enter a valid GCash or Maya Reference No.' }, 400, corsHeaders);
  }

  try {
    await expireStalePendingOrders(env);
    const order = await env.DB.prepare(`
      SELECT id, user_email AS userEmail, plan, exact_amount AS exactAmount, status, reference_no AS referenceNo
      FROM payment_orders
      WHERE id = ?
      LIMIT 1
    `).bind(orderId).first();

    if (!order) {
      return jsonResponse({ success: false, error: 'Order not found.' }, 404, corsHeaders);
    }

    if (getOrderSigningSecret(env)) {
      const authUser = await getAuthenticatedUser(request, env).catch(() => null);
      const isOwnerSession = Boolean(
        authUser?.email && String(authUser.email).toLowerCase() === String(order.userEmail || '').toLowerCase()
      );
      const tokenValid = await verifyOrderToken(env, orderToken, {
        orderId: order.id,
        email: order.userEmail,
        plan: order.plan
      });
      if (!isOwnerSession && !tokenValid) {
        return jsonResponse({ success: false, error: 'Order session could not be verified. Reopen checkout and try again.' }, 403, corsHeaders);
      }
    }

    if (order.status === 'paid') {
      const userRow = await env.DB.prepare(`
        SELECT plan_expires_at AS planExpiresAt FROM users WHERE email = ? LIMIT 1
      `).bind(order.userEmail).first();
      return jsonResponse({
        success: true,
        status: 'paid',
        alreadyPaid: true,
        orderId: order.id,
        plan: order.plan,
        referenceNo: order.referenceNo || referenceNo,
        planExpiresAt: userRow?.planExpiresAt || null
      }, 200, corsHeaders);
    }

    const planConfig = QR_PLANS[order.plan];
    if (!planConfig) {
      return jsonResponse({ success: false, error: 'Order plan is not supported.' }, 400, corsHeaders);
    }

    const existingRefOrder = await env.DB.prepare(`
      SELECT id
      FROM payment_orders
      WHERE UPPER(reference_no) = UPPER(?)
      LIMIT 1
    `).bind(referenceNo).first();

    if (existingRefOrder) {
      return jsonResponse({
        success: false,
        error: 'This reference number has already been used for another order.'
      }, 409, corsHeaders);
    }

    const unclaimed = await env.DB.prepare(`
      SELECT id, amount, reference_no AS referenceNo
      FROM unclaimed_payments
      WHERE UPPER(reference_no) = UPPER(?)
      LIMIT 1
    `).bind(referenceNo).first();

    if (!unclaimed) {
      return jsonResponse({
        success: false,
        error: 'Reference number was not found yet. Wait a few seconds after sending, then try again.'
      }, 404, corsHeaders);
    }

    const receivedAmount = Number(Number(unclaimed.amount).toFixed(2));
    if (!Number.isFinite(receivedAmount) || receivedAmount < planConfig.basePhp) {
      return jsonResponse({
        success: false,
        error: `The received amount (${formatPhp(receivedAmount)}) is below the ${formatPhp(planConfig.basePhp)} minimum for ${planConfig.name}. Please contact support with your Reference No. for assistance or a refund.`
      }, 400, corsHeaders);
    }

    const batchResults = await env.DB.batch([
      env.DB.prepare(`
        DELETE FROM unclaimed_payments
        WHERE id = ? AND UPPER(reference_no) = UPPER(?)
      `).bind(unclaimed.id, unclaimed.referenceNo),
      env.DB.prepare(`
        UPDATE payment_orders
        SET status = 'paid', reference_no = ?
        WHERE id = ? AND status IN ('pending', 'expired')
      `).bind(unclaimed.referenceNo, order.id)
    ]);

    const deleteChanges = Number(batchResults?.[0]?.meta?.changes || 0);
    const updateChanges = Number(batchResults?.[1]?.meta?.changes || 0);
    if (deleteChanges !== 1 || updateChanges !== 1) {
      return jsonResponse({
        success: false,
        error: 'This reference number has already been claimed or the order is no longer eligible.'
      }, 409, corsHeaders);
    }

    const upgraded = await upgradeUserPlan(env, {
      email: order.userEmail,
      plan: order.plan
    });

    const emailResult = await sendPaymentConfirmationEmail(env, {
      email: order.userEmail,
      plan: order.plan,
      amount: receivedAmount,
      referenceNo: unclaimed.referenceNo,
      planExpiresAt: upgraded.planExpiresAt
    });

    return jsonResponse({
      success: true,
      status: 'paid',
      orderId: order.id,
      plan: upgraded.plan,
      referenceNo: unclaimed.referenceNo,
      planExpiresAt: upgraded.planExpiresAt,
      emailSent: emailResult.sent
    }, 200, corsHeaders);
  } catch (error) {
    console.error('Claim reference error:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not claim that reference number. Please try again.' }, 500, corsHeaders);
  }
}

async function sendChristmasConfirmation(env, user, plan) {
  const email = normalizeEmail(user.email);
  const key = String(env.RESEND_API_KEY || env.MAIL_API_KEY || '').trim();
  if (!email || !user.emailVerified || !key) {
    console.warn('Christmas email skipped. Check verified account email and mail configuration.');
    return;
  }
  const name = QR_PLANS[plan].name;
  const expiry = new Intl.DateTimeFormat('en-PH', {
    dateStyle: 'long', timeStyle: 'short', timeZone: 'Asia/Manila'
  }).format(new Date(user.christmasExpiresAt));
  const url = resolveEmailSiteOrigin(env) + '/plans';
  const subject = `Your TesterScan ${name} Christmas pass is active`;
  const message = `You received a 100% Christmas discount on TesterScan ${name}. Your total is ₱0. Your pass is active until ${expiry} (Philippine time). There is no automatic renewal.`;
  const response = await fetch(RESEND_API_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${key}`,
      'Content-Type': 'application/json',
      'Idempotency-Key': `christmas-${CHRISTMAS_CAMPAIGN_YEAR}-${user.id}-${plan}`
    },
    body: JSON.stringify({
      from: env.PAYMENT_MAIL_FROM || env.MAIL_FROM || DEFAULT_PAYMENT_MAIL_FROM,
      to: [email], subject,
      text: `${subject}\n\n${message}\n\nOpen your plan at ${url} using this email address.\n\nMerry Christmas from TesterScan!`,
      html: `<div style="max-width:520px;margin:auto;padding:28px;background:#101010;color:#fafafa;border-radius:16px;font:16px/1.6 Arial,sans-serif">
        <strong style="color:#ffda96">TesterScan · Christmas ${CHRISTMAS_CAMPAIGN_YEAR}</strong>
        <h1 style="font-size:24px">Your ${name} pass is active</h1>
        <p>${escapeHtml(message)}</p>
        <p>Sign in with this email address to access your plan.</p>
        <a href="${escapeHtml(url)}" style="display:inline-block;background:#ffda96;color:#241805;padding:10px 18px;border-radius:8px;text-decoration:none">Open my plan</a>
        <p>Merry Christmas from TesterScan!</p></div>`
    }),
    signal: AbortSignal.timeout(10000)
  });
  if (!response.ok || !(await response.json()).id) throw new Error('Email provider did not confirm submission');
}

export async function handleChristmasPass(request, env, corsHeaders, ctx) {
  const now = new Date();
  if (!christmasOfferActive(env, now)) {
    return jsonResponse({ success: false, error: 'The Christmas offer is unavailable.' }, 404, corsHeaders);
  }
  if (!isTrustedBrowserRequest(request, corsHeaders)) {
    return jsonResponse({ success: false, error: 'Offer request origin was not accepted.' }, 403, corsHeaders);
  }
  const user = await getAuthenticatedUser(request, env);
  if (!user) return jsonResponse({ success: false, error: 'Sign in to claim your pass.' }, 401, corsHeaders);
  const parsed = await parseBoundedJson(request, 3072);
  if (!parsed.ok) return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  const plan = parsed.body?.plan;
  if (plan !== 'pro' && plan !== 'max') {
    return jsonResponse({ success: false, error: 'Choose Pro or Max.' }, 400, corsHeaders);
  }
  const verification = await verifyChristmasCode(request, env, user, parsed.body);
  if (verification) return jsonResponse(verification.body, verification.status, corsHeaders);
  // One window per account per season. Upgrading never resets the clock.
  const expiresAt = new Date(now.getTime() + PASS_DAYS * 86400000).toISOString();
  let activation;
  try {
    activation = await env.DB.prepare(`
      INSERT INTO christmas_passes (user_id, season, plan, expires_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(user_id, season) DO UPDATE SET plan = 'max'
      WHERE christmas_passes.plan = 'pro' AND excluded.plan = 'max'
    `).bind(user.id, CHRISTMAS_CAMPAIGN_YEAR, plan, expiresAt).run();
  } catch (error) {
    console.error('Christmas pass storage unavailable', error.message);
    return jsonResponse({ success: false, error: 'Free activation is temporarily unavailable. Please try again later. No payment is needed.' }, 503, corsHeaders);
  }
  const updated = await withChristmasPass(user, env);
  if (!updated.christmasExpiresAt) {
    return jsonResponse({ success: false, error: 'Your Christmas pass has already expired.' }, 409, corsHeaders);
  }
  // Only an insert or a Pro-to-Max change should generate a confirmation.
  if (activation.meta?.changes === 1) {
    const delivery = sendChristmasConfirmation(env, updated, plan)
      .catch(() => console.error('Christmas confirmation email failed. The pass remains active.'));
    if (ctx?.waitUntil) ctx.waitUntil(delivery);
    else await delivery;
  }
  return jsonResponse({ success: true, user: updated }, 200, corsHeaders);
}

export async function verifyPaidAccess(request, env, { orderId, orderToken, requiredPlan = 'pro' } = {}) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') return { allowed: false, plan: 'free' };

  const tierRank = { free: 0, pro: 1, max: 2 };
  const needed = tierRank[requiredPlan] ?? 1;

  // 1. Check authenticated user session plan in D1.
  const user = await getAuthenticatedUser(request, env).catch(() => null);
  const authUser = await withChristmasPass(user, env).catch(() => user);
  const userPlan = normalizePlan(authUser?.plan) || 'free';
  if (authUser && tierRank[userPlan] >= needed) {
    return { allowed: true, plan: userPlan, planExpiresAt: authUser.planExpiresAt };
  }

  // 2. Check a paid order ID + cryptographic HMAC orderToken (prevents orderId enumeration hijacking).
  const numericOrderId = Number.parseInt(String(orderId ?? ''), 10);
  if (Number.isInteger(numericOrderId) && numericOrderId > 0) {
    try {
      const paidOrder = await env.DB.prepare(`
        SELECT id, plan, user_email AS userEmail, created_at AS createdAt
        FROM payment_orders
        WHERE id = ?
          AND status = 'paid'
          AND created_at >= datetime('now', '-30 days')
        LIMIT 1
      `).bind(numericOrderId).first();
      const orderPlan = normalizePlan(paidOrder?.plan) || 'free';
      if (paidOrder && (tierRank[orderPlan] || 0) >= needed) {
        const tokenValid = await verifyOrderToken(env, orderToken, {
          orderId: paidOrder.id,
          email: paidOrder.userEmail,
          plan: paidOrder.plan
        });
        if (tokenValid) {
          return { allowed: true, plan: orderPlan };
        }
      }
    } catch {
      // Ignore if payment_orders table is absent in isolated tests.
    }
  }

  return { allowed: false, plan: 'free' };
}

export async function handleAdminListUnclaimedPayments(request, env, corsHeaders = {}) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Payment storage is not configured yet.' }, 503, corsHeaders);
  }

  const user = await getAuthenticatedUser(request, env).catch(() => null);
  const adminEmail = String(env?.ADMIN_EMAIL || '').trim().toLowerCase();
  if (!user) {
    return jsonResponse({ success: false, error: 'Sign in to access admin payment records.' }, 401, corsHeaders);
  }
  if (!adminEmail || String(user.email || '').toLowerCase() !== adminEmail) {
    return jsonResponse({ success: false, error: 'Unclaimed payment administration is restricted to the administrator.' }, 403, corsHeaders);
  }

  try {
    await expireStalePendingOrders(env);
    const [unclaimedRows, recentOrderRows] = await Promise.all([
      env.DB.prepare(`
        SELECT id, amount, reference_no AS referenceNo, created_at AS createdAt
        FROM unclaimed_payments
        ORDER BY created_at DESC, id DESC
        LIMIT 100
      `).all(),
      env.DB.prepare(`
        SELECT id, user_email AS userEmail, plan, exact_amount AS exactAmount, reference_no AS referenceNo, status, created_at AS createdAt
        FROM payment_orders
        ORDER BY created_at DESC, id DESC
        LIMIT 100
      `).all()
    ]);

    return jsonResponse({
      success: true,
      unclaimedPayments: (unclaimedRows?.results || []).map((row) => ({
        id: row.id,
        amount: Number(Number(row.amount).toFixed(2)),
        formattedAmount: formatPhp(row.amount),
        referenceNo: row.referenceNo,
        createdAt: row.createdAt
      })),
      recentOrders: (recentOrderRows?.results || []).map((row) => ({
        id: row.id,
        userEmail: row.userEmail,
        plan: row.plan,
        exactAmount: Number(Number(row.exactAmount).toFixed(2)),
        referenceNo: row.referenceNo || null,
        status: row.status,
        createdAt: row.createdAt
      }))
    }, 200, corsHeaders);
  } catch (error) {
    console.error('Admin unclaimed payments error:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not load unclaimed payments.' }, 500, corsHeaders);
  }
}

export async function handleAdminResolveUnclaimedPayment(request, env, corsHeaders = {}) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Payment storage is not configured yet.' }, 503, corsHeaders);
  }

  const user = await getAuthenticatedUser(request, env).catch(() => null);
  const adminEmail = String(env?.ADMIN_EMAIL || '').trim().toLowerCase();
  if (!user) {
    return jsonResponse({ success: false, error: 'Sign in to resolve unclaimed payments.' }, 401, corsHeaders);
  }
  if (!adminEmail || String(user.email || '').toLowerCase() !== adminEmail) {
    return jsonResponse({ success: false, error: 'Unclaimed payment administration is restricted to the administrator.' }, 403, corsHeaders);
  }

  const parsed = await parseBoundedJson(request, 2_048, 'Admin request is too large.');
  if (!parsed.ok) {
    return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  }

  const referenceNo = normalizeReferenceNo(parsed.body?.referenceNo);
  const action = String(parsed.body?.action || 'dismiss').trim().toLowerCase();
  const targetEmail = normalizeEmail(parsed.body?.email);
  const targetPlan = normalizePlan(parsed.body?.plan);

  if (!referenceNo) {
    return jsonResponse({ success: false, error: 'A valid referenceNo is required.' }, 400, corsHeaders);
  }

  try {
    const unclaimed = await env.DB.prepare(`
      SELECT id, amount, reference_no AS referenceNo
      FROM unclaimed_payments
      WHERE UPPER(reference_no) = UPPER(?)
      LIMIT 1
    `).bind(referenceNo).first();

    if (!unclaimed) {
      return jsonResponse({ success: false, error: 'Unclaimed payment reference was not found.' }, 404, corsHeaders);
    }

    if (action === 'upgrade') {
      if (!targetEmail || !targetPlan) {
        return jsonResponse({ success: false, error: 'Both email and plan (pro or max) are required to apply an upgrade.' }, 400, corsHeaders);
      }
      await env.DB.batch([
        env.DB.prepare('DELETE FROM unclaimed_payments WHERE id = ?').bind(unclaimed.id),
        env.DB.prepare(`
          INSERT INTO payment_orders (user_email, plan, exact_amount, reference_no, status)
          VALUES (?, ?, ?, ?, 'paid')
        `).bind(targetEmail, targetPlan, Number(unclaimed.amount), unclaimed.referenceNo)
      ]);
      const upgraded = await upgradeUserPlan(env, { email: targetEmail, plan: targetPlan });
      return jsonResponse({
        success: true,
        action: 'upgrade',
        referenceNo: unclaimed.referenceNo,
        email: targetEmail,
        plan: upgraded.plan,
        planExpiresAt: upgraded.planExpiresAt
      }, 200, corsHeaders);
    }

    await env.DB.prepare('DELETE FROM unclaimed_payments WHERE id = ?').bind(unclaimed.id).run();
    return jsonResponse({
      success: true,
      action: 'dismiss',
      referenceNo: unclaimed.referenceNo
    }, 200, corsHeaders);
  } catch (error) {
    console.error('Admin resolve unclaimed error:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not resolve unclaimed payment.' }, 500, corsHeaders);
  }
}
