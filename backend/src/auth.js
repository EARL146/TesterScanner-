import { createRemoteJWKSet, jwtVerify } from 'jose';
import { validateGmailAddress } from './contact.js';
import { parseBoundedJson } from './http.js';
import { checkRateLimit } from './redisRateLimit.js';
import { withChristmasPass } from './christmas.js';

const GOOGLE_ISSUERS = ['accounts.google.com', 'https://accounts.google.com'];
const GOOGLE_JWKS = createRemoteJWKSet(new URL('https://www.googleapis.com/oauth2/v3/certs'));
const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;
const AUTH_RATE_LIMIT_MAX = 12;
const AUTH_RATE_LIMIT_TTL_SECONDS = 15 * 60;
const EMAIL_OTP_RATE_LIMIT_MAX = 5;
const EMAIL_OTP_TTL_SECONDS = 10 * 60;
const EMAIL_OTP_RESEND_SECONDS = 60;
const RESEND_EMAIL_URL = 'https://api.resend.com/emails';
const TIKTOK_AUTHORIZE_URL = 'https://www.tiktok.com/v2/auth/authorize/';
const TIKTOK_TOKEN_URL = 'https://open.tiktokapis.com/v2/oauth/token/';
const TIKTOK_USER_INFO_URL = 'https://open.tiktokapis.com/v2/user/info/';
const TIKTOK_STATE_TTL_SECONDS = 10 * 60;
const TIKTOK_LINK_TTL_SECONDS = 10 * 60;

function jsonResponse(payload, status, corsHeaders = {}, extraHeaders = {}) {
  const headers = new Headers({
    ...corsHeaders,
    ...extraHeaders,
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store'
  });
  if (Array.isArray(extraHeaders['Set-Cookie'])) {
    headers.delete('Set-Cookie');
    for (const cookie of extraHeaders['Set-Cookie']) headers.append('Set-Cookie', cookie);
  }
  return new Response(JSON.stringify(payload), {
    status,
    headers
  });
}

export function isTrustedBrowserRequest(request, corsHeaders) {
  const origin = request.headers.get('Origin');
  const fetchSite = request.headers.get('Sec-Fetch-Site');
  return Boolean(
    origin &&
    corsHeaders['Access-Control-Allow-Origin'] === origin &&
    fetchSite !== 'cross-site'
  );
}

async function checkAuthRateLimit(request, env) {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown-ip';
  const key = `auth-google-limit:${ip}`;
  return (await checkRateLimit(env, key, AUTH_RATE_LIMIT_MAX, AUTH_RATE_LIMIT_TTL_SECONDS)) !== false;
}

async function checkTikTokRateLimit(request, env) {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown-ip';
  const key = `auth-tiktok-limit:${ip}`;
  return (await checkRateLimit(env, key, AUTH_RATE_LIMIT_MAX, AUTH_RATE_LIMIT_TTL_SECONDS)) !== false;
}

function getCookieName(request) {
  return new URL(request.url).protocol === 'https:'
    ? '__Host-testerscan_session'
    : 'testerscan_session';
}

function getSessionToken(request) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const cookieName = getCookieName(request);
  for (const entry of cookieHeader.split(';')) {
    const separator = entry.indexOf('=');
    if (separator < 0 || entry.slice(0, separator).trim() !== cookieName) continue;
    const value = entry.slice(separator + 1).trim();
    return /^[A-Za-z0-9_-]{40,64}$/.test(value) ? value : '';
  }
  return '';
}

function makeSessionCookie(request, token, maxAge = SESSION_TTL_SECONDS) {
  const secure = new URL(request.url).protocol === 'https:';
  const name = getCookieName(request);
  return `${name}=${token}; Path=/; HttpOnly; SameSite=${secure ? 'None' : 'Lax'}; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}

function transientCookieName(request, name) {
  return new URL(request.url).protocol === 'https:' ? `__Host-${name}` : name;
}

function makeTransientCookie(request, name, value, maxAge) {
  const secure = new URL(request.url).protocol === 'https:';
  const cookieName = transientCookieName(request, name);
  return `${cookieName}=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAge}${secure ? '; Secure' : ''}`;
}

function readTransientCookie(request, name) {
  const cookieHeader = request.headers.get('Cookie') || '';
  const names = new Set([name, `__Host-${name}`]);
  for (const entry of cookieHeader.split(';')) {
    const separator = entry.indexOf('=');
    if (separator < 0 || !names.has(entry.slice(0, separator).trim())) continue;
    try { return decodeURIComponent(entry.slice(separator + 1).trim()); } catch { return ''; }
  }
  return '';
}

function clearTransientCookie(request, name) {
  return makeTransientCookie(request, name, '', 0);
}

function sameSecret(left, right) {
  const a = String(left || '');
  const b = String(right || '');
  let difference = a.length ^ b.length;
  const length = Math.max(a.length, b.length);
  for (let index = 0; index < length; index += 1) {
    difference |= (a.charCodeAt(index) || 0) ^ (b.charCodeAt(index) || 0);
  }
  return difference === 0;
}

const LOCAL_DEV_ORIGINS = new Set([
  'http://localhost:3000',
  'http://localhost:4173',
  'http://localhost:5173',
  'http://127.0.0.1:3000',
  'http://127.0.0.1:4173',
  'http://127.0.0.1:5173'
]);

function loginRedirect(request, env, params = {}, cookies = []) {
  let origin;
  try {
    const reqUrl = new URL(request.url);
    const isLocalWorker = reqUrl.hostname === 'localhost' || reqUrl.hostname === '127.0.0.1' || reqUrl.hostname === '::1';
    if (isLocalWorker) {
      const referer = request.headers.get('Referer');
      if (referer) {
        const refOrigin = new URL(referer).origin;
        if (LOCAL_DEV_ORIGINS.has(refOrigin)) origin = refOrigin;
      }
    }
    if (!origin) {
      origin = new URL(String(env.ALLOWED_ORIGIN || reqUrl.origin)).origin;
    }
  } catch {
    return jsonResponse({ success: false, error: 'TikTok sign-in is not configured yet.' }, 503);
  }
  const target = new URL('/login', origin);
  for (const [key, value] of Object.entries(params)) target.searchParams.set(key, value);
  const headers = new Headers({ Location: target.href, 'Cache-Control': 'no-store' });
  for (const cookie of cookies) headers.append('Set-Cookie', cookie);
  return new Response(null, { status: 302, headers });
}

function tikTokRedirectResponse(url, cookies = []) {
  const headers = new Headers({ Location: url, 'Cache-Control': 'no-store' });
  for (const cookie of cookies) headers.append('Set-Cookie', cookie);
  return new Response(null, { status: 302, headers });
}

function tikTokCredentials(request, env) {
  const clientKey = String(env?.TIKTOK_CLIENT_KEY || '').trim();
  const clientSecret = String(env?.TIKTOK_CLIENT_SECRET || '').trim();
  const redirectUri = String(env?.TIKTOK_REDIRECT_URI || '').trim();
  if (!clientKey || !clientSecret || !redirectUri) return null;
  try {
    const callback = new URL(redirectUri);
    const allowedOrigin = new URL(String(env.ALLOWED_ORIGIN || ''));
    const sameSiteHosts = callback.hostname === allowedOrigin.hostname ||
      callback.hostname.endsWith(`.${allowedOrigin.hostname}`) ||
      allowedOrigin.hostname.endsWith(`.${callback.hostname}`);
    if (
      callback.protocol !== 'https:' ||
      callback.origin !== new URL(request.url).origin ||
      allowedOrigin.protocol !== 'https:' ||
      !sameSiteHosts ||
      callback.pathname !== '/api/auth/tiktok/callback' ||
      callback.search || callback.hash || callback.username || callback.password
    ) return null;
    return { clientKey, clientSecret, redirectUri: callback.href };
  } catch {
    return null;
  }
}

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function randomToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function generateSixDigitCode() {
  const values = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / 1_000_000) * 1_000_000;
  do {
    crypto.getRandomValues(values);
  } while (values[0] >= limit);
  return String(values[0] % 1_000_000).padStart(6, '0');
}

function normalizeEmail(value) {
  const email = String(value || '').trim().toLowerCase();
  if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return '';
  return email;
}

function maskEmail(email) {
  const [local, domain] = email.split('@');
  if (local.length <= 2) return `${local.slice(0, 1)}*@${domain}`;
  return `${local.slice(0, 2)}${'*'.repeat(Math.min(6, Math.max(2, local.length - 3)))}${local.slice(-1)}@${domain}`;
}

function cleanHtml(value) {
  return String(value || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function bytesToHex(bytes) {
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

function hexToBytes(hex) {
  if (!/^[a-f0-9]{64}$/i.test(hex)) return null;
  const bytes = new Uint8Array(32);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

export async function hmacHex(secret, value) {
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']
  );
  const signature = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(value));
  return bytesToHex(signature);
}

async function verifyHmacHex(secret, value, hexSignature) {
  const signature = hexToBytes(hexSignature);
  if (!signature) return false;
  const key = await crypto.subtle.importKey(
    'raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']
  );
  return crypto.subtle.verify('HMAC', key, signature, new TextEncoder().encode(value));
}

async function checkEmailOtpRateLimit(request, env, email) {
  const ip = request.headers.get('cf-connecting-ip') || 'unknown-ip';
  const keys = [`auth-email-ip:${ip}`, `auth-email-address:${await sha256Hex(email)}`];
  return (await checkRateLimit(env, keys, EMAIL_OTP_RATE_LIMIT_MAX, AUTH_RATE_LIMIT_TTL_SECONDS)) !== false;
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

async function sendEmailSignInCode(env, email, code, challengeId) {
  const mailApiKey = String(env.MAIL_API_KEY || '').trim();
  const mailFrom = String(env.MAIL_FROM || 'TesterScan <no-reply@testerscan.me>').trim();
  if (!mailApiKey || !mailFrom) throw new Error('Email delivery is not configured.');
  const siteOrigin = resolveEmailSiteOrigin(env);
  const logoUrl = `${siteOrigin}/assets/testerscan-email-logo.png`;
  const safeCode = cleanHtml(code);
  const html = `
    <div style="margin:0;padding:32px 16px;background:#070809;font-family:Inter,'Segoe UI',Arial,sans-serif;color:#f5f6f7;">
      <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="max-width:520px;margin:0 auto;background:#111315;border:1px solid #262a2e;border-radius:16px;overflow:hidden;">
        <tr>
          <td style="padding:22px 24px 18px;border-bottom:1px solid #22262a;background:#0c0d0f;">
            <table role="presentation" cellpadding="0" cellspacing="0">
              <tr>
                <td style="padding-right:11px;vertical-align:middle;">
                  <img src="${cleanHtml(logoUrl)}" width="36" height="36" alt="TesterScan" style="display:block;width:36px;height:36px;border-radius:9px;border:1px solid #2c3136;background:#000000;" />
                </td>
                <td style="vertical-align:middle;">
                  <div style="font-size:16px;font-weight:700;letter-spacing:-0.02em;color:#ffffff;">TesterScan</div>
                  <div style="font-size:10.5px;color:#8c9398;letter-spacing:0.08em;text-transform:uppercase;">Workspace Sign-In</div>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:26px 24px;">
            <h1 style="margin:0 0 10px;font-size:20px;color:#ffffff;">Your one-time sign-in code</h1>
            <p style="margin:0 0 18px;font-size:13.5px;line-height:1.6;color:#b8bfc4;">Enter this 6-digit code in TesterScan to sign in to your workspace:</p>
            <div style="background:#08090a;border:1px solid #2d3237;border-radius:12px;padding:18px;text-align:center;margin:0 0 18px;">
              <span style="font-family:Consolas,'IBM Plex Mono',monospace;font-size:30px;font-weight:700;letter-spacing:0.3em;color:#ffffff;">${safeCode}</span>
            </div>
            <p style="margin:0;font-size:12px;line-height:1.6;color:#889096;">This code expires in <strong style="color:#d6dce0;">10 minutes</strong> and can be used once. If you did not request this, you can safely ignore this email.</p>
          </td>
        </tr>
      </table>
    </div>
  `.trim();
  const response = await fetch(RESEND_EMAIL_URL, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${mailApiKey}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
      'Idempotency-Key': `testerScan-login-${challengeId}`
    },
    body: JSON.stringify({
      from: mailFrom,
      to: [email],
      subject: 'Your TesterScan sign-in code',
      html,
      text: `Your TesterScan sign-in code is ${code}. It expires in 10 minutes and can be used once. If you did not request this, ignore this email.`
    }),
    signal: AbortSignal.timeout(10_000)
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.id) {
    throw new Error(`Email provider rejected the sign-in message (HTTP ${response.status}${data?.name ? `: ${data.name}` : ''}).`);
  }
}

async function sendWelcomeEmail(env, user) {
  const mailApiKey = String(env?.RESEND_API_KEY || env?.MAIL_API_KEY || '').trim();
  const mailFrom = String(env?.MAIL_FROM || 'TesterScan <noreply@testerscan.me>').trim();
  const email = validEmail(user?.email);
  if (!mailApiKey || !mailFrom || !email) return { sent: false, reason: 'not_configured' };

  const siteOrigin = resolveEmailSiteOrigin(env);
  const logoUrl = `${siteOrigin}/assets/testerscan-email-logo.png`;
  const workspaceLoginUrl = `${siteOrigin}/login`;
  const rawName = cleanText(user?.displayName || email.split('@')[0] || 'there', 80);
  const safeName = cleanHtml(rawName);
  const safeHostLabel = cleanHtml(siteOrigin.replace(/^https?:\/\//, ''));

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
                        <img src="${cleanHtml(logoUrl)}" width="40" height="40" alt="TesterScan" style="display:block;width:40px;height:40px;border-radius:10px;border:1px solid #2c3136;background:#000000;" />
                      </td>
                      <td style="vertical-align:middle;">
                        <div style="font-size:17px;font-weight:700;letter-spacing:-0.02em;color:#ffffff;line-height:1.15;">TesterScan</div>
                        <div style="font-size:11px;color:#8c9398;letter-spacing:0.06em;text-transform:uppercase;margin-top:2px;">Web Security Assessment</div>
                      </td>
                    </tr>
                  </table>
                </td>
                <td align="right" style="vertical-align:middle;">
                  <span style="display:inline-block;padding:5px 10px;border-radius:999px;background:#171a1d;border:1px solid #2f353b;color:#e4e8eb;font-size:10px;font-weight:700;letter-spacing:0.09em;text-transform:uppercase;">Welcome</span>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:26px;">
            <h1 style="margin:0 0 10px;font-size:23px;line-height:1.25;color:#ffffff;letter-spacing:-0.02em;">Welcome to TesterScan, ${safeName}!</h1>
            <p style="margin:0 0 20px;font-size:14px;line-height:1.65;color:#b8bfc4;">Thanks for signing in to <strong style="color:#ffffff;">${safeHostLabel}</strong>. Your personal workspace is active and isolated strictly to your account.</p>

            <table role="presentation" cellpadding="0" cellspacing="0" width="100%" style="margin:0 0 22px;background:#0a0b0d;border:1px solid #23272b;border-radius:12px;">
              <tr>
                <td style="padding:16px 18px;">
                  <div style="margin:0 0 10px;font-size:11px;font-weight:700;letter-spacing:0.1em;text-transform:uppercase;color:#939ba1;">What you can do right now</div>
                  <table role="presentation" cellpadding="0" cellspacing="0" width="100%">
                    <tr><td style="padding:0 8px 8px 0;vertical-align:top;color:#ffffff;font-weight:700;">&#10003;</td><td style="padding:0 0 8px 0;color:#cfd4d7;font-size:13px;line-height:1.55;">Run free read-only HTTPS, security header, and public DNS assessments on your authorized domains.</td></tr>
                    <tr><td style="padding:0 8px 8px 0;vertical-align:top;color:#ffffff;font-weight:700;">&#10003;</td><td style="padding:0 0 8px 0;color:#cfd4d7;font-size:13px;line-height:1.55;">Keep your scan history and reports saved privately to your account with one-click JSON exports.</td></tr>
                    <tr><td style="padding:0 8px 0 0;vertical-align:top;color:#ffffff;font-weight:700;">&#10003;</td><td style="padding:0;color:#cfd4d7;font-size:13px;line-height:1.55;">Unlock Pro or Max anytime for Report-Only CSP configs, frontend JS secret audits, AI fix prompts, and full .zip bundles.</td></tr>
                  </table>
                </td>
              </tr>
            </table>

            <table role="presentation" cellpadding="0" cellspacing="0" style="margin:0 0 20px;">
              <tr>
                <td style="border-radius:10px;background:#ffffff;">
                  <a href="${cleanHtml(workspaceLoginUrl)}" style="display:inline-block;padding:12px 20px;font-size:13.5px;font-weight:700;color:#08090a;text-decoration:none;">Sign in to TesterScan Workspace &rarr;</a>
                </td>
              </tr>
            </table>

            <p style="margin:0;padding-top:16px;border-top:1px solid #22262a;font-size:12px;line-height:1.6;color:#838a90;">
              Read-only checks only &middot; Always verify you own or have explicit permission before assessing a domain.
            </p>
          </td>
        </tr>
      </table>
    </div>
  `.trim();

  const text = [
    `Welcome to TesterScan, ${rawName}!`,
    '',
    `Thanks for signing in to ${siteOrigin.replace(/^https?:\/\//, '')}. Your personal workspace is active and private to your account.`,
    '',
    'What you can do right now:',
    '- Run free read-only HTTPS, security header, and public DNS assessments on your authorized domains.',
    '- Keep your scan history and reports saved privately to your account with one-click JSON exports.',
    '- Unlock Pro or Max anytime for Report-Only CSP configs, frontend JS secret audits, AI fix prompts, and full .zip bundles.',
    '',
    `Sign in to your workspace: ${workspaceLoginUrl}`
  ].join('\n');

  try {
    const response = await fetch(RESEND_EMAIL_URL, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${mailApiKey}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'Idempotency-Key': `testerscan-welcome-${user.id}`
      },
      body: JSON.stringify({
        from: mailFrom,
        to: [email],
        subject: 'Welcome to TesterScan — Your workspace is ready',
        html,
        text
      }),
      signal: AbortSignal.timeout(8_000)
    });
    const data = await response.json().catch(() => ({}));
    return { sent: Boolean(response.ok && data?.id) };
  } catch {
    return { sent: false, reason: 'network_error' };
  }
}

async function claimAndSendWelcomeEmail(env, user) {
  if (!env?.DB || typeof env.DB.prepare !== 'function' || !user?.id || !user?.email) return;
  const mailApiKey = String(env?.RESEND_API_KEY || env?.MAIL_API_KEY || '').trim();
  if (!mailApiKey) return;
  const now = new Date().toISOString();
  try {
    const claimed = await env.DB.prepare(`
      UPDATE users
      SET welcome_email_sent_at = ?
      WHERE id = ? AND welcome_email_sent_at IS NULL
    `).bind(now, user.id).run();
    if (Number(claimed?.meta?.changes || 0) !== 1) return;
    const result = await sendWelcomeEmail(env, user);
    if (!result.sent) {
      await env.DB.prepare(`
        UPDATE users
        SET welcome_email_sent_at = NULL
        WHERE id = ? AND welcome_email_sent_at = ?
      `).bind(user.id, now).run().catch(() => {});
    }
  } catch {
    // Gracefully skip if schema column isn't present in older test stubs.
  }
}

function scheduleWelcomeEmail(env, user, ctx) {
  const promise = claimAndSendWelcomeEmail(env, user);
  if (ctx && typeof ctx.waitUntil === 'function') {
    ctx.waitUntil(promise);
  }
}

function cleanText(value, maxLength) {
  return String(value || '').replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim().slice(0, maxLength);
}

function validEmail(value) {
  const email = String(value || '').trim().toLowerCase();
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : '';
}

function validGoogleAvatarUrl(value) {
  try {
    const url = new URL(String(value || '').trim());
    const host = url.hostname.toLowerCase();
    if (url.protocol !== 'https:' || (host !== 'googleusercontent.com' && !host.endsWith('.googleusercontent.com'))) {
      return null;
    }
    return url.href.length <= 2_048 ? url.href : null;
  } catch {
    return null;
  }
}

function validTikTokAvatarUrl(value) {
  try {
    const url = new URL(String(value || '').trim());
    const host = url.hostname.toLowerCase();
    const trustedHost = host.endsWith('.tiktokcdn.com') || host.endsWith('.tiktokcdn-us.com');
    if (url.protocol !== 'https:' || !trustedHost) return null;
    return url.href.length <= 2_048 ? url.href : null;
  } catch {
    return null;
  }
}

export async function getAuthenticatedUser(request, env = {}) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') return null;
  const token = getSessionToken(request);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const now = new Date().toISOString();
  try {
    const row = await env.DB.prepare(`
      SELECT u.id, u.email, u.display_name AS displayName, u.avatar_url AS avatarUrl,
             u.email_verified AS emailVerified,
             COALESCE(u.domains_scanned_count, 0) AS domainsScannedCount,
             CASE
               WHEN u.plan IN ('pro', 'max') AND u.plan_expires_at > datetime('now') THEN u.plan
               ELSE 'free'
             END AS plan,
             CASE
               WHEN u.plan IN ('pro', 'max') AND u.plan_expires_at > datetime('now') THEN u.plan_expires_at
               ELSE NULL
             END AS planExpiresAt
      FROM auth_sessions s
      JOIN users u ON u.id = s.user_id
      WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?
        AND EXISTS (
          SELECT 1 FROM auth_identities i
          WHERE i.user_id = u.id AND i.provider IN ('google', 'email', 'tiktok')
        )
      LIMIT 1
    `).bind(tokenHash, now).first();
    return row || null;
  } catch {
    try {
      const row = await env.DB.prepare(`
        SELECT u.id, u.email, u.display_name AS displayName, u.avatar_url AS avatarUrl,
               u.email_verified AS emailVerified,
               CASE
                 WHEN u.plan IN ('pro', 'max') AND u.plan_expires_at > datetime('now') THEN u.plan
                 ELSE 'free'
               END AS plan,
               CASE
                 WHEN u.plan IN ('pro', 'max') AND u.plan_expires_at > datetime('now') THEN u.plan_expires_at
                 ELSE NULL
               END AS planExpiresAt
        FROM auth_sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?
          AND EXISTS (
            SELECT 1 FROM auth_identities i
            WHERE i.user_id = u.id AND i.provider IN ('google', 'email', 'tiktok')
          )
        LIMIT 1
      `).bind(tokenHash, now).first();
      return row || null;
    } catch {
      return env.DB.prepare(`
        SELECT u.id, u.email, u.display_name AS displayName, u.avatar_url AS avatarUrl,
               u.email_verified AS emailVerified
        FROM auth_sessions s
        JOIN users u ON u.id = s.user_id
        WHERE s.token_hash = ? AND s.revoked_at IS NULL AND s.expires_at > ?
          AND EXISTS (
            SELECT 1 FROM auth_identities i
            WHERE i.user_id = u.id AND i.provider IN ('google', 'email', 'tiktok')
          )
        LIMIT 1
      `).bind(tokenHash, now).first();
    }
  }
}

export async function handleGoogleSignIn(request, env, corsHeaders = {}, ctx = null) {
  if (!isTrustedBrowserRequest(request, corsHeaders)) {
    return jsonResponse({ success: false, error: 'Sign-in request origin was not accepted.' }, 403, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.prepare !== 'function' || typeof env.DB.batch !== 'function') {
    return jsonResponse({ success: false, error: 'Account storage is not configured yet.' }, 503, corsHeaders);
  }
  const clientId = String(env.GOOGLE_CLIENT_ID || '').trim();
  if (!clientId) {
    return jsonResponse({ success: false, error: 'Google sign-in is not configured yet. Add the Google Web client ID to the Worker settings.' }, 503, corsHeaders);
  }
  if (!(await checkAuthRateLimit(request, env))) {
    return jsonResponse({ success: false, error: 'Too many sign-in attempts. Wait a few minutes and try again.' }, 429, corsHeaders);
  }

  const parsed = await parseBoundedJson(request, 16_384);
  if (!parsed.ok) return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  const credential = String(parsed.body?.credential || '').trim();
  if (!credential || credential.length > 12_000) {
    return jsonResponse({ success: false, error: 'Google did not return a valid sign-in credential.' }, 400, corsHeaders);
  }
  const expectedEmail = validEmail(parsed.body?.expectedEmail);
  const suppliedExpectedEmail = String(parsed.body?.expectedEmail || '').trim();
  if (suppliedExpectedEmail && !expectedEmail) {
    return jsonResponse({ success: false, error: 'Enter a valid email address.' }, 400, corsHeaders);
  }

  let payload;
  try {
    const verified = await jwtVerify(credential, GOOGLE_JWKS, {
      algorithms: ['RS256'],
      issuer: GOOGLE_ISSUERS,
      audience: clientId,
      maxTokenAge: '1h',
      clockTolerance: 5
    });
    payload = verified.payload;
  } catch {
    return jsonResponse({ success: false, error: 'Google could not verify this sign-in. Try again.' }, 401, corsHeaders);
  }

  const subject = cleanText(payload.sub, 255);
  const email = payload.email_verified === true ? validEmail(payload.email) : '';
  if (!subject || !email) {
    return jsonResponse({ success: false, error: 'Use a Google account with a verified email address.' }, 401, corsHeaders);
  }
  if (expectedEmail && expectedEmail !== email) {
    return jsonResponse({ success: false, error: 'The Google account you selected does not match the email address you entered.' }, 409, corsHeaders);
  }

  const displayName = cleanText(payload.name || email.split('@')[0], 120);
  const avatarUrl = validGoogleAvatarUrl(payload.picture);
  const now = new Date().toISOString();
  const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  const newUserId = crypto.randomUUID();
  const newIdentityId = crypto.randomUUID();

  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT OR IGNORE INTO users (id, email, display_name, avatar_url, email_verified, created_at, updated_at)
        SELECT ?, ?, ?, ?, 1, ?, ?
        WHERE NOT EXISTS (
          SELECT 1 FROM auth_identities WHERE provider = 'google' AND provider_subject = ?
        )
      `).bind(newUserId, email, displayName, avatarUrl, now, now, subject),
      env.DB.prepare(`
        INSERT OR IGNORE INTO auth_identities (id, user_id, provider, provider_subject, provider_email)
        SELECT ?, id, 'google', ?, ? FROM users
        WHERE email = ?
          AND NOT EXISTS (
            SELECT 1 FROM auth_identities WHERE provider = 'google' AND provider_subject = ?
          )
      `).bind(newIdentityId, subject, email, email, subject),
      env.DB.prepare(`
        UPDATE auth_identities SET provider_email = ?
        WHERE provider = 'google' AND provider_subject = ?
      `).bind(email, subject),
      env.DB.prepare(`
        UPDATE users SET display_name = ?, avatar_url = ?, email_verified = 1, updated_at = ?
        WHERE id = (
          SELECT user_id FROM auth_identities WHERE provider = 'google' AND provider_subject = ?
        )
      `).bind(displayName, avatarUrl, now, subject),
      env.DB.prepare(`
        INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at)
        SELECT ?, user_id, ?, ? FROM auth_identities
        WHERE provider = 'google' AND provider_subject = ?
      `).bind(tokenHash, now, expiresAt, subject)
    ]);

    const user = await env.DB.prepare(`
      SELECT u.id, u.email, u.display_name AS displayName, u.avatar_url AS avatarUrl,
             u.email_verified AS emailVerified
      FROM auth_identities i JOIN users u ON u.id = i.user_id
      WHERE i.provider = 'google' AND i.provider_subject = ? LIMIT 1
    `).bind(subject).first();
    if (!user) throw new Error('Verified identity was not linked to an account.');

    scheduleWelcomeEmail(env, user, ctx);

    return jsonResponse({ success: true, user, expiresAt }, 200, corsHeaders, {
      'Set-Cookie': makeSessionCookie(request, token)
    });
  } catch (error) {
    console.error('Could not create TesterScan account session:', error instanceof Error ? error.message : 'unknown error');
    return jsonResponse({ success: false, error: 'Could not save the account session. Please try again.' }, 500, corsHeaders);
  }
}

export async function handleTikTokSignInStart(request, env) {
  const config = tikTokCredentials(request, env);
  if (!config || !env?.DB || typeof env.DB.prepare !== 'function' || typeof env.DB.batch !== 'function') {
    return loginRedirect(request, env, { auth: 'tiktok_not_configured' });
  }
  try {
    if (!(await checkTikTokRateLimit(request, env))) {
      return loginRedirect(request, env, { auth: 'tiktok_rate_limited' }, [
        clearTransientCookie(request, 'testerscan_tiktok_state'),
        clearTransientCookie(request, 'testerscan_tiktok_link')
      ]);
    }
    const state = randomToken();
    const authorizeUrl = new URL(TIKTOK_AUTHORIZE_URL);
    authorizeUrl.searchParams.set('client_key', config.clientKey);
    authorizeUrl.searchParams.set('scope', 'user.info.basic');
    authorizeUrl.searchParams.set('response_type', 'code');
    authorizeUrl.searchParams.set('redirect_uri', config.redirectUri);
    authorizeUrl.searchParams.set('state', state);
    authorizeUrl.searchParams.set('disable_auto_auth', '0');
    return tikTokRedirectResponse(authorizeUrl.href, [
      makeTransientCookie(request, 'testerscan_tiktok_state', state, TIKTOK_STATE_TTL_SECONDS),
      clearTransientCookie(request, 'testerscan_tiktok_link')
    ]);
  } catch {
    return loginRedirect(request, env, { auth: 'tiktok_error' });
  }
}

export async function handleTikTokSignInCallback(request, env, ctx = null) {
  const clearCookies = [
    clearTransientCookie(request, 'testerscan_tiktok_state'),
    clearTransientCookie(request, 'testerscan_tiktok_link')
  ];
  const config = tikTokCredentials(request, env);
  if (!config || !env?.DB || typeof env.DB.prepare !== 'function' || typeof env.DB.batch !== 'function') {
    return loginRedirect(request, env, { auth: 'tiktok_not_configured' }, clearCookies);
  }

  const params = new URL(request.url).searchParams;
  const returnedState = String(params.get('state') || '');
  const cookieState = readTransientCookie(request, 'testerscan_tiktok_state');
  if (!returnedState || !cookieState || !sameSecret(returnedState, cookieState)) {
    return loginRedirect(request, env, { auth: 'tiktok_state_error' }, clearCookies);
  }
  if (params.has('error')) {
    return loginRedirect(request, env, { auth: 'tiktok_cancelled' }, clearCookies);
  }
  const code = String(params.get('code') || '');
  if (!code || code.length > 4_096) {
    return loginRedirect(request, env, { auth: 'tiktok_error' }, clearCookies);
  }

  try {
    const tokenResponse = await fetch(TIKTOK_TOKEN_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        Accept: 'application/json',
        'Cache-Control': 'no-cache'
      },
      body: new URLSearchParams({
        client_key: config.clientKey,
        client_secret: config.clientSecret,
        code,
        grant_type: 'authorization_code',
        redirect_uri: config.redirectUri
      }),
      signal: AbortSignal.timeout(10_000)
    });
    const tokenData = await tokenResponse.json().catch(() => ({}));
    const accessToken = String(tokenData.access_token || '');
    const tokenOpenId = cleanText(tokenData.open_id, 255);
    if (!tokenResponse.ok || !accessToken || !tokenOpenId) {
      return loginRedirect(request, env, { auth: 'tiktok_error' }, clearCookies);
    }

    const profileUrl = new URL(TIKTOK_USER_INFO_URL);
    profileUrl.searchParams.set('fields', 'open_id,display_name,avatar_url');
    const profileResponse = await fetch(profileUrl, {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(10_000)
    });
    const profileData = await profileResponse.json().catch(() => ({}));
    const profile = profileData?.data?.user;
    const profileOpenId = cleanText(profile?.open_id, 255);
    if (
      !profileResponse.ok ||
      !profile ||
      !profileOpenId ||
      profileOpenId !== tokenOpenId ||
      (profileData?.error?.code && !['ok', '0'].includes(String(profileData.error.code)))
    ) {
      return loginRedirect(request, env, { auth: 'tiktok_error' }, clearCookies);
    }

    const displayName = cleanText(profile.display_name, 120) || 'TikTok user';
    const avatarUrl = validTikTokAvatarUrl(profile.avatar_url);
    const now = new Date().toISOString();
    const linkedUser = await env.DB.prepare(`
      SELECT u.id, u.email, u.display_name AS displayName, u.avatar_url AS avatarUrl,
             u.email_verified AS emailVerified
      FROM auth_identities i JOIN users u ON u.id = i.user_id
      WHERE i.provider = 'tiktok' AND i.provider_subject = ? LIMIT 1
    `).bind(tokenOpenId).first();

    if (linkedUser) {
      const sessionToken = randomToken();
      const tokenHash = await sha256Hex(sessionToken);
      const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
      await env.DB.batch([
        env.DB.prepare(`
          UPDATE users
          SET display_name = COALESCE(NULLIF(display_name, ''), ?),
              avatar_url = COALESCE(avatar_url, ?), updated_at = ?
          WHERE id = ?
        `).bind(displayName, avatarUrl, now, linkedUser.id),
        env.DB.prepare(`INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)`)
          .bind(tokenHash, linkedUser.id, now, expiresAt)
      ]);
      const user = await env.DB.prepare(`
        SELECT id, email, display_name AS displayName, avatar_url AS avatarUrl,
               email_verified AS emailVerified
        FROM users WHERE id = ? LIMIT 1
      `).bind(linkedUser.id).first();
      if (!user) throw new Error('TikTok identity user was not found after session creation.');
      scheduleWelcomeEmail(env, user, ctx);
      const dashboardUrl = new URL('/dashboard', new URL(String(env.ALLOWED_ORIGIN)).origin).href;
      return tikTokRedirectResponse(dashboardUrl, [
        makeSessionCookie(request, sessionToken),
        ...clearCookies
      ]);
    }

    await env.DB.prepare(`
      DELETE FROM tiktok_auth_challenges
      WHERE expires_at <= ? OR consumed_at IS NOT NULL
    `).bind(now).run();
    const pendingId = crypto.randomUUID();
    const expiresAt = new Date(Date.now() + TIKTOK_LINK_TTL_SECONDS * 1000).toISOString();
    await env.DB.prepare(`
      INSERT INTO tiktok_auth_challenges (id, open_id, display_name, avatar_url, created_at, expires_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `).bind(pendingId, tokenOpenId, displayName, avatarUrl, now, expiresAt).run();
    return loginRedirect(request, env, { auth: 'tiktok_verify_email' }, [
      clearTransientCookie(request, 'testerscan_tiktok_state'),
      makeTransientCookie(request, 'testerscan_tiktok_link', pendingId, TIKTOK_LINK_TTL_SECONDS)
    ]);
  } catch (error) {
    console.error('TikTok sign-in could not be completed:', error instanceof Error ? error.message : 'provider or database error');
    return loginRedirect(request, env, { auth: 'tiktok_error' }, clearCookies);
  }
}

export async function handlePromoConsent(request, env, corsHeaders) {
  const reply = (status, data = {}) => jsonResponse({ success: status === 200, ...data }, status, corsHeaders);
  if (request.method === 'POST' && !isTrustedBrowserRequest(request, corsHeaders)) return reply(403);
  const user = await getAuthenticatedUser(request, env);
  if (!user?.id) return reply(401);
  if (request.method === 'GET') {
    const row = await env.DB.prepare('SELECT user_id FROM promo_subscribers WHERE user_id = ?').bind(user.id).first();
    return reply(200, { optedIn: Boolean(row), userId: user.id });
  }
  const parsed = await parseBoundedJson(request, 1024, 'Preference payload too large.');
  if (!parsed.ok) return reply(parsed.status);
  const { optedIn, userId } = parsed.body || {};
  if (typeof optedIn !== 'boolean') return reply(400);
  if (userId !== user.id) return reply(409);
  if (optedIn && (!user.emailVerified || !user.email)) return reply(403);
  await env.DB.prepare(`
    INSERT INTO promo_consent (user_id, email, opted_in, opted_in_at, opted_out_at, notice_version)
    VALUES (?, ?, ?, CASE WHEN ? = 1 THEN CURRENT_TIMESTAMP END,
            CASE WHEN ? = 0 THEN CURRENT_TIMESTAMP END, 'offers-v1')
    ON CONFLICT(user_id) DO UPDATE SET
      email = excluded.email, opted_in = excluded.opted_in,
      opted_in_at = COALESCE(excluded.opted_in_at, promo_consent.opted_in_at),
      opted_out_at = excluded.opted_out_at, notice_version = excluded.notice_version
    WHERE promo_consent.opted_in != excluded.opted_in OR promo_consent.email != excluded.email
  `).bind(user.id, user.email, Number(optedIn), Number(optedIn), Number(optedIn)).run();
  return reply(200, { optedIn, userId: user.id });
}

export async function handleGetAuthSession(request, env, corsHeaders = {}) {
  const origin = request.headers.get('Origin');
  if ((origin && !isTrustedBrowserRequest(request, corsHeaders)) || request.headers.get('Sec-Fetch-Site') === 'cross-site') {
    return jsonResponse({ success: false, error: 'Session request origin was not accepted.' }, 403, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Account storage is not configured yet.' }, 503, corsHeaders);
  }
  try {
    const user = await withChristmasPass(await getAuthenticatedUser(request, env), env);
    const adminEmail = String(env.ADMIN_EMAIL || '').trim().toLowerCase();
    const isAdmin = Boolean(user && adminEmail && String(user.email || '').toLowerCase() === adminEmail);
    return jsonResponse({ success: true, authenticated: Boolean(user), user: user || null, isAdmin }, 200, corsHeaders);
  } catch {
    return jsonResponse({ success: false, error: 'Could not load the account session.' }, 500, corsHeaders);
  }
}

export async function handleLogout(request, env, corsHeaders = {}) {
  if (!isTrustedBrowserRequest(request, corsHeaders)) {
    return jsonResponse({ success: false, error: 'Sign-out request origin was not accepted.' }, 403, corsHeaders);
  }
  const token = getSessionToken(request);
  if (token && env?.DB && typeof env.DB.prepare === 'function') {
    try {
      const tokenHash = await sha256Hex(token);
      await env.DB.prepare(`UPDATE auth_sessions SET revoked_at = ? WHERE token_hash = ? AND revoked_at IS NULL`)
        .bind(new Date().toISOString(), tokenHash).run();
    } catch {
      return jsonResponse({ success: false, error: 'Could not safely end the account session.' }, 500, corsHeaders);
    }
  }
  return jsonResponse({ success: true }, 200, corsHeaders, {
    'Set-Cookie': makeSessionCookie(request, '', 0)
  });
}

export async function handleRequestEmailSignInCode(request, env, corsHeaders = {}) {
  if (!isTrustedBrowserRequest(request, corsHeaders)) {
    return jsonResponse({ success: false, error: 'Sign-in request origin was not accepted.' }, 403, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Account storage is not configured yet.' }, 503, corsHeaders);
  }
  const pepper = String(env.OTP_PEPPER || '').trim();
  if (pepper.length < 32 || !String(env.MAIL_API_KEY || '').trim()) {
    return jsonResponse({ success: false, error: 'Email sign-in is not configured yet.' }, 503, corsHeaders);
  }

  const parsed = await parseBoundedJson(request, 2_048);
  if (!parsed.ok) return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  const email = normalizeEmail(parsed.body?.email);
  const gmailAddress = validateGmailAddress(email);
  if (!email || !gmailAddress.valid) {
    const error = email && !email.endsWith('@gmail.com')
      ? 'Use a Gmail address to receive an email sign-in code.'
      : (gmailAddress.error || 'Please enter a valid Gmail address.');
    return jsonResponse({ success: false, error }, 400, corsHeaders);
  }

  try {
    const recent = await env.DB.prepare(`
      SELECT created_at AS createdAt FROM sign_in_challenges
      WHERE email = ? AND consumed_at IS NULL AND datetime(created_at) > datetime('now', '-60 seconds')
      ORDER BY created_at DESC LIMIT 1
    `).bind(email).first();
    if (recent?.createdAt) {
      const elapsed = Math.max(0, Math.floor((Date.now() - Date.parse(recent.createdAt)) / 1000));
      const retryAfterSeconds = Math.max(1, EMAIL_OTP_RESEND_SECONDS - elapsed);
      return jsonResponse({ success: false, error: `Wait ${retryAfterSeconds} seconds before requesting another code.`, retryAfterSeconds }, 429, corsHeaders);
    }
    if (!(await checkEmailOtpRateLimit(request, env, email))) {
      return jsonResponse({
        success: false,
        error: 'Too many sign-in code requests. Try again in 15 minutes.',
        retryAfterSeconds: AUTH_RATE_LIMIT_TTL_SECONDS
      }, 429, corsHeaders);
    }

    const challengeId = crypto.randomUUID();
    const code = generateSixDigitCode();
    const codeHash = await hmacHex(pepper, `account-login|${challengeId}|${email}|${code}`);
    const createdAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() + EMAIL_OTP_TTL_SECONDS * 1000).toISOString();
    await env.DB.prepare(`
      INSERT INTO sign_in_challenges (id, email, code_hash, attempt_count, max_attempts, created_at, expires_at)
      VALUES (?, ?, ?, 0, 5, ?, ?)
    `).bind(challengeId, email, codeHash, createdAt, expiresAt).run();

    try {
      await sendEmailSignInCode(env, email, code, challengeId);
    } catch (error) {
      await env.DB.prepare(`UPDATE sign_in_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL`)
        .bind(new Date().toISOString(), challengeId).run().catch(() => {});
      console.error('Could not deliver account sign-in code:', error instanceof Error ? error.message : 'email provider error');
      return jsonResponse({ success: false, error: 'Could not send the sign-in code. Check the email settings and try again.' }, 502, corsHeaders);
    }

    return jsonResponse({ success: true, challengeId, email: maskEmail(email), expiresAt, resendAfterSeconds: EMAIL_OTP_RESEND_SECONDS }, 200, corsHeaders);
  } catch (error) {
    console.error('Could not create account sign-in challenge:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not start email sign-in. Please try again.' }, 500, corsHeaders);
  }
}

export async function handleVerifyEmailSignInCode(request, env, corsHeaders = {}, ctx = null) {
  if (!isTrustedBrowserRequest(request, corsHeaders)) {
    return jsonResponse({ success: false, error: 'Sign-in request origin was not accepted.' }, 403, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Account storage is not configured yet.' }, 503, corsHeaders);
  }
  const pepper = String(env.OTP_PEPPER || '').trim();
  if (pepper.length < 32) return jsonResponse({ success: false, error: 'Email sign-in is not configured yet.' }, 503, corsHeaders);

  const parsed = await parseBoundedJson(request, 2_048);
  if (!parsed.ok) return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  const email = normalizeEmail(parsed.body?.email);
  const challengeId = String(parsed.body?.challengeId || '').trim();
  const code = String(parsed.body?.code || '').trim();
  if (!email || !validateGmailAddress(email).valid || !/^[0-9a-f-]{36}$/i.test(challengeId) || !/^\d{6}$/.test(code)) {
    return jsonResponse({ success: false, error: 'Enter a valid Gmail address and the six-digit sign-in code.' }, 400, corsHeaders);
  }

  try {
    const pendingTikTokId = readTransientCookie(request, 'testerscan_tiktok_link');
    let pendingTikTok = null;
    if (pendingTikTokId) {
      if (!/^[0-9a-f-]{36}$/i.test(pendingTikTokId)) {
        return jsonResponse({ success: false, error: 'TikTok sign-in expired. Start again with TikTok.' }, 409, corsHeaders, {
          'Set-Cookie': clearTransientCookie(request, 'testerscan_tiktok_link')
        });
      }
      pendingTikTok = await env.DB.prepare(`
        SELECT id, open_id AS openId, display_name AS displayName, avatar_url AS avatarUrl
        FROM tiktok_auth_challenges
        WHERE id = ? AND consumed_at IS NULL AND expires_at > ? LIMIT 1
      `).bind(pendingTikTokId, new Date().toISOString()).first();
      if (!pendingTikTok) {
        return jsonResponse({ success: false, error: 'TikTok sign-in expired. Start again with TikTok.' }, 409, corsHeaders, {
          'Set-Cookie': clearTransientCookie(request, 'testerscan_tiktok_link')
        });
      }
    }

    const challenge = await env.DB.prepare(`
      SELECT code_hash AS codeHash, attempt_count AS attemptCount, max_attempts AS maxAttempts,
             expires_at AS expiresAt, consumed_at AS consumedAt
      FROM sign_in_challenges WHERE id = ? AND email = ? LIMIT 1
    `).bind(challengeId, email).first();
    if (!challenge) return jsonResponse({ success: false, error: 'That sign-in code is not valid. Request a new one.' }, 404, corsHeaders);
    if (challenge.consumedAt) return jsonResponse({ success: false, error: 'That sign-in code was already used. Request a new one.' }, 409, corsHeaders);
    if (Date.parse(challenge.expiresAt) <= Date.now()) {
      await env.DB.prepare(`UPDATE sign_in_challenges SET consumed_at = ? WHERE id = ? AND consumed_at IS NULL`)
        .bind(new Date().toISOString(), challengeId).run();
      return jsonResponse({ success: false, error: 'That sign-in code expired. Request a new one.' }, 410, corsHeaders);
    }
    if (Number(challenge.attemptCount) >= Number(challenge.maxAttempts)) {
      return jsonResponse({ success: false, error: 'Too many incorrect codes. Request a new one.' }, 429, corsHeaders);
    }

    const valid = await verifyHmacHex(pepper, `account-login|${challengeId}|${email}|${code}`, challenge.codeHash);
    const now = new Date().toISOString();
    if (!valid) {
      await env.DB.prepare(`
        UPDATE sign_in_challenges SET attempt_count = attempt_count + 1
        WHERE id = ? AND consumed_at IS NULL AND attempt_count < max_attempts
      `).bind(challengeId).run();
      const attemptsRemaining = Math.max(0, Number(challenge.maxAttempts) - Number(challenge.attemptCount) - 1);
      return jsonResponse({ success: false, error: 'The sign-in code is incorrect.', attemptsRemaining }, 401, corsHeaders);
    }

    const existingEmailUser = await env.DB.prepare(`SELECT id FROM users WHERE email = ? LIMIT 1`).bind(email).first();
    const newUserId = crypto.randomUUID();
    const targetUserId = existingEmailUser?.id || newUserId;
    if (pendingTikTok) {
      const existingTikTokIdentity = await env.DB.prepare(`
        SELECT user_id AS userId FROM auth_identities
        WHERE provider = 'tiktok' AND provider_subject = ? LIMIT 1
      `).bind(pendingTikTok.openId).first();
      if (existingTikTokIdentity && existingTikTokIdentity.userId !== targetUserId) {
        return jsonResponse({ success: false, error: 'This TikTok account is already linked to a different TesterScan account. Sign in with TikTok instead.' }, 409, corsHeaders, {
          'Set-Cookie': clearTransientCookie(request, 'testerscan_tiktok_link')
        });
      }
    }

    const consumed = await env.DB.prepare(`
      UPDATE sign_in_challenges SET consumed_at = ?
      WHERE id = ? AND email = ? AND consumed_at IS NULL AND attempt_count = ? AND expires_at > ?
    `).bind(now, challengeId, email, challenge.attemptCount, now).run();
    if (Number(consumed?.meta?.changes || 0) !== 1) {
      return jsonResponse({ success: false, error: 'That sign-in code has already been used or expired. Request a new one.' }, 409, corsHeaders);
    }

    const identityId = crypto.randomUUID();
    const sessionToken = randomToken();
    const tokenHash = await sha256Hex(sessionToken);
    const expiresAt = new Date(Date.now() + SESSION_TTL_SECONDS * 1000).toISOString();
    const statements = [
      env.DB.prepare(`INSERT OR IGNORE INTO users (id, email, email_verified, created_at, updated_at) VALUES (?, ?, 1, ?, ?)`)
        .bind(newUserId, email, now, now),
      env.DB.prepare(`
        INSERT OR IGNORE INTO auth_identities (id, user_id, provider, provider_subject, provider_email)
        SELECT ?, id, 'email', ?, ? FROM users WHERE email = ?
      `).bind(identityId, email, email, email),
      env.DB.prepare(`UPDATE users SET email_verified = 1, updated_at = ? WHERE email = ?`).bind(now, email),
    ];
    if (pendingTikTok) {
      const tiktokConsumedAt = `${now}|${crypto.randomUUID()}`;
      statements.push(
        env.DB.prepare(`
          UPDATE tiktok_auth_challenges SET consumed_at = ?
          WHERE id = ? AND consumed_at IS NULL AND expires_at > ?
        `).bind(tiktokConsumedAt, pendingTikTok.id, now),
        env.DB.prepare(`
          INSERT OR IGNORE INTO auth_identities (id, user_id, provider, provider_subject, provider_email)
          SELECT ?, ?, 'tiktok', ?, NULL FROM tiktok_auth_challenges
          WHERE id = ? AND consumed_at = ?
        `).bind(crypto.randomUUID(), targetUserId, pendingTikTok.openId, pendingTikTok.id, tiktokConsumedAt),
        env.DB.prepare(`
          UPDATE users
          SET display_name = COALESCE(NULLIF(display_name, ''), ?),
              avatar_url = COALESCE(avatar_url, ?), updated_at = ?
          WHERE id = ? AND EXISTS (
            SELECT 1 FROM auth_identities
            WHERE provider = 'tiktok' AND provider_subject = ? AND user_id = ?
          )
        `).bind(pendingTikTok.displayName, pendingTikTok.avatarUrl, now, targetUserId, pendingTikTok.openId, targetUserId)
      );
    }
    const sessionStatement = pendingTikTok
      ? env.DB.prepare(`
          INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at)
          SELECT ?, e.user_id, ?, ? FROM auth_identities e
          WHERE e.provider = 'email' AND e.provider_subject = ?
            AND EXISTS (
              SELECT 1 FROM auth_identities t
              WHERE t.provider = 'tiktok' AND t.provider_subject = ? AND t.user_id = e.user_id
            )
        `).bind(tokenHash, now, expiresAt, email, pendingTikTok.openId)
      : env.DB.prepare(`
          INSERT INTO auth_sessions (token_hash, user_id, created_at, expires_at)
          SELECT ?, user_id, ?, ? FROM auth_identities WHERE provider = 'email' AND provider_subject = ?
        `).bind(tokenHash, now, expiresAt, email);
    statements.push(sessionStatement);
    await env.DB.batch(statements);
    const user = await env.DB.prepare(`
      SELECT u.id, u.email, u.display_name AS displayName, u.avatar_url AS avatarUrl,
             u.email_verified AS emailVerified
      FROM auth_identities i JOIN users u ON u.id = i.user_id
      WHERE i.provider = 'email' AND i.provider_subject = ? LIMIT 1
    `).bind(email).first();
    if (!user) throw new Error('Verified email identity was not linked to an account.');
    if (pendingTikTok) {
      const linkedTikTokIdentity = await env.DB.prepare(`
        SELECT user_id AS userId FROM auth_identities
        WHERE provider = 'tiktok' AND provider_subject = ? LIMIT 1
      `).bind(pendingTikTok.openId).first();
      if (!linkedTikTokIdentity || linkedTikTokIdentity.userId !== user.id) {
        return jsonResponse({ success: false, error: 'Could not link that TikTok account. Start again with TikTok.' }, 409, corsHeaders, {
          'Set-Cookie': clearTransientCookie(request, 'testerscan_tiktok_link')
        });
      }
    }

    scheduleWelcomeEmail(env, user, ctx);

    return jsonResponse({ success: true, user, expiresAt }, 200, corsHeaders, {
      'Set-Cookie': pendingTikTok
        ? [makeSessionCookie(request, sessionToken), clearTransientCookie(request, 'testerscan_tiktok_link')]
        : makeSessionCookie(request, sessionToken)
    });
  } catch (error) {
    console.error('Could not complete account email sign-in:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not finish sign-in. Please request a new code and try again.' }, 500, corsHeaders);
  }
}
