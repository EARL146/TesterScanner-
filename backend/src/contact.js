import { parseBoundedJson } from './http.js';

const DEFAULT_ADMIN_EMAIL = 'earlypajo@gmail.com';
const DEFAULT_MAIL_FROM = 'TesterScan <no-reply@testerscan.me>';
const RESEND_API_URL = 'https://api.resend.com/emails';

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

function getNow(env) {
  return typeof env?.__now === 'function' ? env.__now() : Date.now();
}

function stripControlChars(value, allowNewlines = false) {
  const str = String(value || '');
  return allowNewlines
    ? str.replace(/\r\n?/g, '\n').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '')
    : str.replace(/[\u0000-\u001F\u007F]/g, ' ');
}

function escapeHtml(value) {
  return String(value || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function validateGmailAddress(rawEmail) {
  const cleaned = stripControlChars(rawEmail).trim().toLowerCase();
  if (!cleaned || cleaned.length > 254) {
    return { valid: false, error: 'Please enter a valid @gmail.com address.' };
  }
  const atIndex = cleaned.indexOf('@');
  if (atIndex <= 0 || atIndex !== cleaned.lastIndexOf('@')) {
    return { valid: false, error: 'Please enter a valid @gmail.com address.' };
  }
  const local = cleaned.slice(0, atIndex);
  const domain = cleaned.slice(atIndex + 1);

  if (domain !== 'gmail.com') {
    return { valid: false, error: 'Only @gmail.com addresses are supported for contact verification.' };
  }

  const plusIndex = local.indexOf('+');
  const username = plusIndex >= 0 ? local.slice(0, plusIndex) : local;
  const plusTag = plusIndex >= 0 ? local.slice(plusIndex + 1) : '';
  if (username.length < 6 || username.length > 30) {
    return { valid: false, error: 'Real @gmail.com usernames must be between 6 and 30 characters long.' };
  }
  if (
    local.length > 64 ||
    username.startsWith('.') ||
    username.endsWith('.') ||
    username.includes('..') ||
    !/^[a-z0-9.]+$/.test(username) ||
    (plusIndex >= 0 && (!plusTag || plusTag.includes('+') || !/^[a-z0-9._-]+$/.test(plusTag)))
  ) {
    return { valid: false, error: 'Please enter a valid @gmail.com address.' };
  }

  // Canonicalize dot/plus variations for rate limiting while keeping entered Gmail for delivery.
  const baseLocal = username.replace(/\./g, '');
  if (!baseLocal) {
    return { valid: false, error: 'Please enter a valid @gmail.com address.' };
  }
  return {
    valid: true,
    email: cleaned,
    canonicalEmail: `${baseLocal}@gmail.com`
  };
}

export function maskEmail(email) {
  const [local, domain] = String(email || '').split('@');
  if (!local || !domain) return 'your Gmail address';
  if (local.length <= 2) return `${local[0] || '*'}*@${domain}`;
  return `${local.slice(0, 2)}${'*'.repeat(Math.min(6, Math.max(2, local.length - 3)))}${local.slice(-1)}@${domain}`;
}

export function validateContactForm(body = {}) {
  const fullName = stripControlChars(body.fullName).replace(/\s+/g, ' ').trim();
  if (fullName.length < 2 || fullName.length > 100) {
    return { valid: false, error: 'Full Name must be between 2 and 100 characters.' };
  }

  const gmailCheck = validateGmailAddress(body.email);
  if (!gmailCheck.valid) {
    return { valid: false, error: gmailCheck.error };
  }

  const subject = stripControlChars(body.subject).replace(/\s+/g, ' ').trim();
  if (subject.length < 3 || subject.length > 150) {
    return { valid: false, error: 'Subject must be between 3 and 150 characters.' };
  }

  const message = stripControlChars(body.message, true).trim();
  if (message.length < 10 || message.length > 4000) {
    return { valid: false, error: 'Message must be between 10 and 4,000 characters.' };
  }

  return {
    valid: true,
    data: {
      fullName,
      email: gmailCheck.email,
      canonicalEmail: gmailCheck.canonicalEmail,
      subject,
      message
    }
  };
}

async function sha256Hex(input) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(input)));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function hmacSha256Hex(secret, input) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(String(secret)),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const digest = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(String(input)));
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, '0'))
    .join('');
}

async function computeMessageDigest({ email, fullName, subject, message }) {
  return sha256Hex(JSON.stringify([email, fullName, subject, message]));
}

function generateSixDigitOtp() {
  const buf = new Uint32Array(1);
  const limit = Math.floor(0x100000000 / 1_000_000) * 1_000_000;
  let value;
  do {
    crypto.getRandomValues(buf);
    value = buf[0];
  } while (value >= limit);
  return String(value % 1_000_000).padStart(6, '0');
}

function generateVerificationToken() {
  const bytes = new Uint8Array(32);
  crypto.getRandomValues(bytes);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function resolveContactEnv(env = {}) {
  const mailApiKey = String(env.MAIL_API_KEY || '').trim();
  const otpPepper = String(env.OTP_PEPPER || '').trim();
  const adminEmail = String(env.ADMIN_EMAIL || DEFAULT_ADMIN_EMAIL).trim() || DEFAULT_ADMIN_EMAIL;
  const mailFrom = String(env.MAIL_FROM || DEFAULT_MAIL_FROM).trim() || DEFAULT_MAIL_FROM;
  const doNamespace = env.CONTACT_OTP_DO;

  return {
    configured: Boolean(mailApiKey && otpPepper.length >= 32 && doNamespace),
    mailApiKey,
    otpPepper,
    adminEmail,
    mailFrom,
    doNamespace
  };
}

async function callDo(namespace, name, path, payload) {
  const id = namespace.idFromName(name);
  const stub = namespace.get(id);
  const response = await stub.fetch(`https://contact-otp.internal${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  const data = await response.json().catch(() => ({}));
  return { status: response.status, data };
}

async function sendViaResend({ mailApiKey, mailFrom, to, subject, html, text, replyTo, idempotencyKey }) {
  const payload = {
    from: mailFrom,
    to: [to],
    subject,
    html,
    text
  };
  if (replyTo) payload.reply_to = replyTo;

  try {
    const headers = {
      Authorization: `Bearer ${mailApiKey}`,
      'Content-Type': 'application/json',
      Accept: 'application/json'
    };
    if (idempotencyKey) headers['Idempotency-Key'] = idempotencyKey;
    const response = await fetch(RESEND_API_URL, {
      method: 'POST',
      headers,
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(10_000)
    });

    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data?.id) {
      return {
        ok: false,
        error: 'The email delivery provider could not send the email right now. Please try again shortly.'
      };
    }
    return { ok: true, id: String(data.id) };
  } catch {
    return {
      ok: false,
      error: 'The email delivery provider could not send the email right now. Please try again shortly.'
    };
  }
}

function buildOtpEmail({ otp, fullName }) {
  const safeName = escapeHtml(fullName);
  const safeOtp = escapeHtml(otp);
  const subject = 'Your TesterScan verification code';

  const html = `
<div style="font-family:Inter,'Segoe UI',Arial,sans-serif;background:#0a0b0b;color:#f5f5f3;padding:32px 20px;">
  <div style="max-width:520px;margin:0 auto;background:#121314;border:1px solid #26292a;border-radius:12px;padding:28px;">
    <table role="presentation" cellpadding="0" cellspacing="0" style="margin-bottom:18px;">
      <tr>
        <td style="padding-right:10px;vertical-align:middle;">
          <img src="https://testerscan.me/assets/testerscan-email-logo.png" width="34" height="34" alt="TesterScan" style="display:block;width:34px;height:34px;border-radius:8px;border:1px solid #2c3136;background:#000000;" />
        </td>
        <td style="vertical-align:middle;">
          <div style="font-size:15px;font-weight:700;color:#ffffff;line-height:1.15;">TesterScan</div>
          <div style="font-size:10px;letter-spacing:0.12em;text-transform:uppercase;color:#9da3a1;">Verification</div>
        </td>
      </tr>
    </table>
    <h1 style="margin:0 0 12px;font-size:20px;color:#ffffff;">Confirm your Gmail address</h1>
    <p style="margin:0 0 20px;font-size:14px;line-height:1.6;color:#c3c7c5;">
      Hi ${safeName}, enter this 6-digit verification code to verify your contact message preview on TesterScan:
    </p>
    <div style="background:#080909;border:1px solid #303436;border-radius:10px;padding:16px;text-align:center;margin-bottom:20px;">
      <span style="font-family:'IBM Plex Mono',Consolas,monospace;font-size:28px;font-weight:700;letter-spacing:0.28em;color:#ffffff;">${safeOtp}</span>
    </div>
    <p style="margin:0;font-size:12px;line-height:1.6;color:#919694;">
      This code expires in <strong>5 minutes</strong> and can only be used once. If you did not request this code, you can safely ignore this email.
    </p>
  </div>
</div>`.trim();

  const text = [
    'TesterScan Contact Verification',
    '',
    `Hi ${fullName},`,
    '',
    `Your 6-digit verification code is: ${otp}`,
    '',
    'This code expires in 5 minutes and can only be used once.',
    'If you did not request this code, you can ignore this email.'
  ].join('\n');

  return { subject, html, text };
}

function buildAdminContactEmail({ fullName, email, subject, message, sentAt, requestId }) {
  const safeName = escapeHtml(fullName);
  const safeEmail = escapeHtml(email);
  const safeSubject = escapeHtml(subject);
  const safeMessage = escapeHtml(message).replace(/\n/g, '<br />');
  const safeTimestamp = escapeHtml(sentAt);
  const safeId = escapeHtml(requestId);

  const emailSubject = `[TesterScan Contact] ${subject}`;

  const html = `
<div style="font-family:Inter,Segoe UI,Arial,sans-serif;background:#0a0b0b;color:#f5f5f3;padding:28px 18px;">
  <div style="max-width:620px;margin:0 auto;background:#121314;border:1px solid #26292a;border-radius:12px;padding:28px;">
    <div style="font-size:11px;letter-spacing:0.12em;text-transform:uppercase;color:#12dccb;margin-bottom:8px;">TesterScan · Verified Contact Message</div>
    <h1 style="margin:0 0 18px;font-size:20px;color:#ffffff;">${safeSubject}</h1>
    <table style="width:100%;border-collapse:collapse;margin-bottom:20px;font-size:13px;">
      <tr><td style="padding:8px 0;color:#8f9593;width:150px;border-bottom:1px solid #222526;">Full Name</td><td style="padding:8px 0;color:#f4f4f1;border-bottom:1px solid #222526;">${safeName}</td></tr>
      <tr><td style="padding:8px 0;color:#8f9593;border-bottom:1px solid #222526;">Verified Gmail</td><td style="padding:8px 0;color:#f4f4f1;border-bottom:1px solid #222526;">${safeEmail}</td></tr>
      <tr><td style="padding:8px 0;color:#8f9593;border-bottom:1px solid #222526;">Submitted At</td><td style="padding:8px 0;color:#c8ccca;border-bottom:1px solid #222526;">${safeTimestamp}</td></tr>
      <tr><td style="padding:8px 0;color:#8f9593;border-bottom:1px solid #222526;">Request ID</td><td style="padding:8px 0;font-family:Consolas,monospace;font-size:12px;color:#c8ccca;border-bottom:1px solid #222526;">${safeId}</td></tr>
    </table>
    <div style="font-size:11px;letter-spacing:0.08em;text-transform:uppercase;color:#8f9593;margin-bottom:8px;">Message</div>
    <div style="background:#080909;border:1px solid #282c2d;border-radius:10px;padding:16px;font-size:14px;line-height:1.65;color:#eceee9;">
      ${safeMessage}
    </div>
  </div>
</div>`.trim();

  const text = [
    'TesterScan — Verified Contact Message',
    '----------------------------------------',
    `Full Name:      ${fullName}`,
    `Verified Gmail: ${email}`,
    `Subject:        ${subject}`,
    `Submitted At:   ${sentAt}`,
    `Request ID:     ${requestId}`,
    '----------------------------------------',
    '',
    message
  ].join('\n');

  return { subject: emailSubject, html, text };
}

async function parseJsonBody(request, maxBytes = 20_480) {
  return parseBoundedJson(request, maxBytes);
}

export async function handleContactRequestOtp(request, env, corsHeaders) {
  const config = resolveContactEnv(env);
  if (!config.configured) {
    return jsonResponse({ success: false, error: 'Contact email verification service is not configured yet.' }, 503, corsHeaders);
  }

  const parsed = await parseJsonBody(request);
  if (!parsed.ok) return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);

  const form = validateContactForm(parsed.body);
  if (!form.valid) {
    return jsonResponse({ success: false, error: form.error }, 400, corsHeaders);
  }

  const { fullName, email, canonicalEmail, subject, message } = form.data;
  const now = getNow(env);
  const clientIp = request.headers.get('cf-connecting-ip') || 'unknown-ip';

  // 1. Atomic IP rate limit
  const ipLimit = await callDo(config.doNamespace, `ip:${clientIp}`, '/ip/consume', { bucket: 'otpRequest', now });
  if (!ipLimit.data.allowed) {
    return jsonResponse({
      success: false,
      error: ipLimit.data.error || 'Too many requests. Please try again later.',
      retryAfterSeconds: ipLimit.data.retryAfterSeconds
    }, 429, corsHeaders);
  }

  // 2. Atomic per-email cooldown & window limit
  const emailReserve = await callDo(config.doNamespace, `email:${canonicalEmail}`, '/email/reserve-otp', { now });
  if (!emailReserve.data.allowed) {
    return jsonResponse({
      success: false,
      error: emailReserve.data.error || 'Please wait before requesting another code.',
      retryAfterSeconds: emailReserve.data.retryAfterSeconds
    }, 429, corsHeaders);
  }

  const requestedChallengeId = String(parsed.body?.challengeId || '').trim();
  const isResend = /^[0-9a-f-]{36}$/i.test(requestedChallengeId);
  const challengeId = isResend ? requestedChallengeId : crypto.randomUUID();

  const otp = generateSixDigitOtp();
  const otpHash = await hmacSha256Hex(config.otpPepper, `otp:${challengeId}:${otp}`);
  const messageDigest = await computeMessageDigest({ email, fullName, subject, message });

  let challengeResult;
  if (isResend) {
    challengeResult = await callDo(config.doNamespace, `challenge:${challengeId}`, '/challenge/resend', {
      email,
      messageDigest,
      otpHash,
      now
    });
  } else {
    challengeResult = await callDo(config.doNamespace, `challenge:${challengeId}`, '/challenge/create', {
      challengeId,
      email,
      canonicalEmail,
      messageDigest,
      otpHash,
      now
    });
  }

  if (!challengeResult.data?.ok) {
    await callDo(config.doNamespace, `email:${canonicalEmail}`, '/email/rollback-cooldown', { now });
    return jsonResponse({
      success: false,
      error: challengeResult.data?.error || 'Could not initiate verification.',
      retryAfterSeconds: challengeResult.data?.retryAfterSeconds
    }, challengeResult.status || 400, corsHeaders);
  }

  // Deliver OTP ONLY to the user's Gmail address (never to ADMIN_EMAIL)
  const otpEmail = buildOtpEmail({ otp, fullName });
  const delivery = await sendViaResend({
    mailApiKey: config.mailApiKey,
    mailFrom: config.mailFrom,
    to: email,
    subject: otpEmail.subject,
    html: otpEmail.html,
    text: otpEmail.text,
    idempotencyKey: `contact-otp-${challengeId}-${otpHash.slice(0, 16)}`
  });

  if (!delivery.ok) {
    await callDo(config.doNamespace, `email:${canonicalEmail}`, '/email/rollback-cooldown', { now });
    return jsonResponse({ success: false, error: delivery.error }, 502, corsHeaders);
  }

  return jsonResponse({
    success: true,
    challengeId,
    maskedEmail: maskEmail(email),
    expiresInSeconds: challengeResult.data.expiresInSeconds || 300,
    resendCooldownSeconds: challengeResult.data.resendCooldownSeconds || 60
  }, 200, corsHeaders);
}

export async function handleContactVerifyOtp(request, env, corsHeaders) {
  const config = resolveContactEnv(env);
  if (!config.configured) {
    return jsonResponse({ success: false, error: 'Contact email verification service is not configured yet.' }, 503, corsHeaders);
  }

  const parsed = await parseJsonBody(request);
  if (!parsed.ok) return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);

  const challengeId = String(parsed.body?.challengeId || '').trim();
  if (!/^[0-9a-f-]{36}$/i.test(challengeId)) {
    return jsonResponse({ success: false, error: 'Invalid verification session identifier.' }, 400, corsHeaders);
  }

  const otp = String(parsed.body?.otp || '').trim();
  if (!/^\d{6}$/.test(otp)) {
    return jsonResponse({ success: false, error: 'Enter the 6-digit verification code sent to your Gmail.' }, 400, corsHeaders);
  }

  const form = validateContactForm(parsed.body);
  if (!form.valid) {
    return jsonResponse({ success: false, error: form.error }, 400, corsHeaders);
  }

  const now = getNow(env);
  const clientIp = request.headers.get('cf-connecting-ip') || 'unknown-ip';
  const ipLimit = await callDo(config.doNamespace, `ip:${clientIp}`, '/ip/consume', { bucket: 'otpVerify', now });
  if (!ipLimit.data.allowed) {
    return jsonResponse({ success: false, error: ipLimit.data.error }, 429, corsHeaders);
  }

  const { fullName, email, subject, message } = form.data;
  const messageDigest = await computeMessageDigest({ email, fullName, subject, message });
  const otpHash = await hmacSha256Hex(config.otpPepper, `otp:${challengeId}:${otp}`);
  const verificationToken = generateVerificationToken();
  const tokenHash = await hmacSha256Hex(config.otpPepper, `token:${challengeId}:${verificationToken}`);

  const verifyResult = await callDo(config.doNamespace, `challenge:${challengeId}`, '/challenge/verify', {
    email,
    messageDigest,
    otpHash,
    tokenHash,
    now
  });

  if (!verifyResult.data?.ok) {
    return jsonResponse({
      success: false,
      error: verifyResult.data?.error || 'OTP verification failed.',
      attemptsRemaining: verifyResult.data?.attemptsRemaining
    }, verifyResult.status || 400, corsHeaders);
  }

  return jsonResponse({
    success: true,
    verified: true,
    challengeId,
    verificationToken,
    expiresInSeconds: verifyResult.data.expiresInSeconds || 600
  }, 200, corsHeaders);
}

export async function handleContactSend(request, env, corsHeaders) {
  const config = resolveContactEnv(env);
  if (!config.configured) {
    return jsonResponse({ success: false, error: 'Contact email delivery service is not configured yet.' }, 503, corsHeaders);
  }

  const parsed = await parseJsonBody(request);
  if (!parsed.ok) return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);

  const challengeId = String(parsed.body?.challengeId || '').trim();
  if (!/^[0-9a-f-]{36}$/i.test(challengeId)) {
    return jsonResponse({ success: false, error: 'Invalid verification session identifier.' }, 400, corsHeaders);
  }

  const verificationToken = String(parsed.body?.verificationToken || '').trim();
  if (!verificationToken || verificationToken.length < 20 || verificationToken.length > 128) {
    return jsonResponse({ success: false, error: 'Complete Gmail OTP verification before sending.' }, 403, corsHeaders);
  }

  const form = validateContactForm(parsed.body);
  if (!form.valid) {
    return jsonResponse({ success: false, error: form.error }, 400, corsHeaders);
  }

  const now = getNow(env);
  const clientIp = request.headers.get('cf-connecting-ip') || 'unknown-ip';
  const ipLimit = await callDo(config.doNamespace, `ip:${clientIp}`, '/ip/consume', { bucket: 'contactSend', now });
  if (!ipLimit.data.allowed) {
    return jsonResponse({ success: false, error: ipLimit.data.error }, 429, corsHeaders);
  }

  const { fullName, email, subject, message } = form.data;
  const messageDigest = await computeMessageDigest({ email, fullName, subject, message });
  const tokenHash = await hmacSha256Hex(config.otpPepper, `token:${challengeId}:${verificationToken}`);

  const lockResult = await callDo(config.doNamespace, `challenge:${challengeId}`, '/challenge/begin-send', {
    email,
    messageDigest,
    tokenHash,
    now
  });

  if (!lockResult.data?.ok) {
    return jsonResponse({
      success: false,
      error: lockResult.data?.error || 'Could not authorize message delivery.'
    }, lockResult.status || 403, corsHeaders);
  }

  const sentAt = String(lockResult.data.sentAt || new Date(now).toISOString());
  const adminEmailContent = buildAdminContactEmail({
    fullName,
    email,
    subject,
    message,
    sentAt,
    requestId: challengeId
  });

  // Administrator destination is strictly controlled by server environment (never request body).
  const delivery = await sendViaResend({
    mailApiKey: config.mailApiKey,
    mailFrom: config.mailFrom,
    to: config.adminEmail,
    replyTo: email,
    subject: adminEmailContent.subject,
    html: adminEmailContent.html,
    text: adminEmailContent.text,
    idempotencyKey: `contact-message-${challengeId}`
  });

  if (!delivery.ok) {
    await callDo(config.doNamespace, `challenge:${challengeId}`, '/challenge/complete-send', {
      success: false,
      now
    });
    return jsonResponse({ success: false, error: delivery.error }, 502, corsHeaders);
  }

  await callDo(config.doNamespace, `challenge:${challengeId}`, '/challenge/complete-send', {
    success: true,
    providerMessageId: delivery.id,
    sentAt,
    now
  });

  return jsonResponse({
    success: true,
    requestId: challengeId,
    sentAt
  }, 200, corsHeaders);
}
