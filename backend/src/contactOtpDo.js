const OTP_TTL_MS = 5 * 60 * 1000;
const TOKEN_TTL_MS = 10 * 60 * 1000;
const RESEND_COOLDOWN_MS = 60 * 1000;
const MAX_VERIFY_ATTEMPTS = 5;
const MAX_RESENDS = 3;
const MAX_SEND_FAILURES = 3;

const IP_LIMITS = {
  otpRequest: { max: 10, windowMs: 15 * 60 * 1000 },
  otpVerify: { max: 25, windowMs: 15 * 60 * 1000 },
  contactSend: { max: 6, windowMs: 30 * 60 * 1000 }
};

const EMAIL_OTP_WINDOW_MS = 30 * 60 * 1000;
const EMAIL_OTP_MAX_PER_WINDOW = 6;
const CHALLENGE_RETENTION_MS = 30 * 60 * 1000;

function timingSafeEqualHex(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length || a.length === 0) {
    return false;
  }
  let diff = 0;
  for (let i = 0; i < a.length; i += 1) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

function doJson(payload, status = 200) {
  return new Response(JSON.stringify(payload), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    }
  });
}

/**
 * Transactional Cloudflare Durable Object for Contact Us OTP state,
 * single-use token locks, resend cooldowns, and atomic IP/email rate limiting.
 * Compatible with SQLite-backed Durable Objects (new_sqlite_classes) and unit tests.
 */
export class ContactOtpDurableObject {
  constructor(state, env = {}) {
    this.state = state;
    this.env = env;
    this.queue = Promise.resolve();
  }

  enqueue(fn) {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => {});
    return run;
  }

  async fetch(request) {
    return this.enqueue(async () => {
      const url = new URL(request.url);
      let body = {};
      if (request.method === 'POST') {
        body = await request.json().catch(() => ({}));
      }

      const now = Number.isFinite(body.now) ? body.now : Date.now();

      if (url.pathname === '/ip/consume') {
        return this.handleIpConsume(body.bucket, now);
      }
      if (url.pathname === '/email/reserve-otp') {
        return this.handleEmailReserveOtp(now);
      }
      if (url.pathname === '/email/rollback-cooldown') {
        return this.handleEmailRollbackCooldown();
      }
      if (url.pathname === '/challenge/create') {
        return this.handleChallengeCreate(body, now);
      }
      if (url.pathname === '/challenge/resend') {
        return this.handleChallengeResend(body, now);
      }
      if (url.pathname === '/challenge/verify') {
        return this.handleChallengeVerify(body, now);
      }
      if (url.pathname === '/challenge/begin-send') {
        return this.handleChallengeBeginSend(body, now);
      }
      if (url.pathname === '/challenge/complete-send') {
        return this.handleChallengeCompleteSend(body, now);
      }

      return doJson({ ok: false, error: 'Unknown Durable Object action.' }, 404);
    });
  }

  async handleIpConsume(bucket, now) {
    const rule = IP_LIMITS[bucket];
    if (!rule) return doJson({ ok: false, error: 'Invalid rate-limit bucket.' }, 400);

    const key = `ip:${bucket}`;
    const state = (await this.state.storage.get(key)) || { count: 0, resetAt: now + rule.windowMs };

    if (now >= state.resetAt) {
      const fresh = { count: 1, resetAt: now + rule.windowMs };
      await this.state.storage.put(key, fresh);
      return doJson({ ok: true, allowed: true, remaining: rule.max - 1 });
    }

    if (state.count >= rule.max) {
      const retryAfterSeconds = Math.max(1, Math.ceil((state.resetAt - now) / 1000));
      return doJson({
        ok: false,
        allowed: false,
        retryAfterSeconds,
        error: 'Too many requests from this network. Please wait before trying again.'
      }, 429);
    }

    state.count += 1;
    await this.state.storage.put(key, state);
    return doJson({ ok: true, allowed: true, remaining: Math.max(0, rule.max - state.count) });
  }

  async handleEmailReserveOtp(now) {
    const record = (await this.state.storage.get('email_limits')) || {
      count: 0,
      resetAt: now + EMAIL_OTP_WINDOW_MS,
      lastSentAt: 0
    };

    if (record.lastSentAt && now - record.lastSentAt < RESEND_COOLDOWN_MS) {
      const retryAfterSeconds = Math.max(1, Math.ceil((RESEND_COOLDOWN_MS - (now - record.lastSentAt)) / 1000));
      return doJson({
        ok: false,
        allowed: false,
        retryAfterSeconds,
        error: `Please wait ${retryAfterSeconds} seconds before requesting another verification code.`
      }, 429);
    }

    if (now >= record.resetAt) {
      record.count = 0;
      record.resetAt = now + EMAIL_OTP_WINDOW_MS;
    }

    if (record.count >= EMAIL_OTP_MAX_PER_WINDOW) {
      const retryAfterSeconds = Math.max(1, Math.ceil((record.resetAt - now) / 1000));
      return doJson({
        ok: false,
        allowed: false,
        retryAfterSeconds,
        error: 'Too many verification codes requested for this Gmail address. Please try again later.'
      }, 429);
    }

    record.count += 1;
    record.lastSentAt = now;
    await this.state.storage.put('email_limits', record);
    return doJson({ ok: true, allowed: true });
  }

  async handleEmailRollbackCooldown() {
    const record = await this.state.storage.get('email_limits');
    if (record) {
      record.lastSentAt = 0;
      await this.state.storage.put('email_limits', record);
    }
    return doJson({ ok: true });
  }

  async handleChallengeCreate(body, now) {
    const record = {
      challengeId: String(body.challengeId || ''),
      email: String(body.email || ''),
      canonicalEmail: String(body.canonicalEmail || ''),
      messageDigest: String(body.messageDigest || ''),
      otpHash: String(body.otpHash || ''),
      createdAt: now,
      expiresAt: now + OTP_TTL_MS,
      lastSentAt: now,
      resendCount: 0,
      attempts: 0,
      otpUsed: false,
      verificationTokenHash: '',
      tokenExpiresAt: 0,
      sendStatus: 'pending',
      sendStartedAt: '',
      sendFailures: 0,
      sentAt: '',
      providerMessageId: ''
    };

    await this.state.storage.put('challenge', record);
    await this.scheduleChallengeCleanup(now);
    return doJson({ ok: true, expiresInSeconds: Math.round(OTP_TTL_MS / 1000), resendCooldownSeconds: Math.round(RESEND_COOLDOWN_MS / 1000) });
  }

  async handleChallengeResend(body, now) {
    const record = await this.state.storage.get('challenge');
    if (!record) {
      return doJson({ ok: false, error: 'Verification session not found. Please click Preview Message again.' }, 404);
    }
    if (record.sendStatus === 'sent') {
      return doJson({ ok: false, error: 'This message has already been sent.' }, 409);
    }
    if (record.email !== body.email) {
      return doJson({ ok: false, error: 'Gmail address does not match the original verification request.' }, 403);
    }
    if (record.messageDigest !== body.messageDigest) {
      return doJson({ ok: false, error: 'Message content changed. Please restart verification with Preview Message.' }, 403);
    }
    if (record.sendStatus !== 'pending') {
      return doJson({ ok: false, error: 'Start a new verification request before requesting another code.' }, 409);
    }
    if (now - record.lastSentAt < RESEND_COOLDOWN_MS) {
      const retryAfterSeconds = Math.max(1, Math.ceil((RESEND_COOLDOWN_MS - (now - record.lastSentAt)) / 1000));
      return doJson({
        ok: false,
        retryAfterSeconds,
        error: `Please wait ${retryAfterSeconds} seconds before requesting a new code.`
      }, 429);
    }
    if (record.resendCount >= MAX_RESENDS) {
      return doJson({ ok: false, error: 'Maximum resend attempts reached for this message. Please start a new verification request.' }, 429);
    }

    record.otpHash = String(body.otpHash || '');
    record.expiresAt = now + OTP_TTL_MS;
    record.lastSentAt = now;
    record.resendCount += 1;
    record.attempts = 0;
    record.otpUsed = false;
    record.verificationTokenHash = '';
    record.tokenExpiresAt = 0;
    record.sendStatus = 'pending';
    record.sendStartedAt = '';

    await this.state.storage.put('challenge', record);
    await this.scheduleChallengeCleanup(now);
    return doJson({
      ok: true,
      expiresInSeconds: Math.round(OTP_TTL_MS / 1000),
      resendCooldownSeconds: Math.round(RESEND_COOLDOWN_MS / 1000),
      resendsRemaining: MAX_RESENDS - record.resendCount
    });
  }

  async handleChallengeVerify(body, now) {
    const record = await this.state.storage.get('challenge');
    if (!record) {
      return doJson({ ok: false, error: 'Verification session not found. Please click Preview Message again.' }, 404);
    }
    if (record.sendStatus === 'sent') {
      return doJson({ ok: false, error: 'This verification request has already been used.' }, 409);
    }
    if (record.email !== body.email) {
      return doJson({ ok: false, error: 'Email address does not match the original verification request.' }, 403);
    }
    if (record.messageDigest !== body.messageDigest) {
      return doJson({ ok: false, error: 'Message content changed after requesting the code. Please click Preview Message again.' }, 403);
    }
    if (record.otpUsed || record.sendStatus === 'sent' || record.sendStatus === 'verified') {
      return doJson({ ok: false, error: 'This verification code has already been used. Request a new code if needed.' }, 409);
    }
    if (now > record.expiresAt) {
      record.otpUsed = true;
      await this.state.storage.put('challenge', record);
      return doJson({ ok: false, error: 'Verification code expired after 5 minutes. Please request a new code.' }, 410);
    }
    if (record.attempts >= MAX_VERIFY_ATTEMPTS) {
      record.otpUsed = true;
      await this.state.storage.put('challenge', record);
      return doJson({ ok: false, error: 'Maximum verification attempts exceeded. Please request a new verification code.' }, 429);
    }

    const matched = timingSafeEqualHex(record.otpHash, String(body.otpHash || ''));
    if (!matched) {
      record.attempts += 1;
      const attemptsRemaining = Math.max(0, MAX_VERIFY_ATTEMPTS - record.attempts);
      if (record.attempts >= MAX_VERIFY_ATTEMPTS) {
        record.otpUsed = true;
      }
      await this.state.storage.put('challenge', record);
      return doJson({
        ok: false,
        attemptsRemaining,
        error: attemptsRemaining > 0
          ? `Invalid verification code. ${attemptsRemaining} attempt${attemptsRemaining === 1 ? '' : 's'} remaining.`
          : 'Maximum verification attempts (5) exceeded. Please request a new code.'
      }, attemptsRemaining > 0 ? 400 : 429);
    }

    record.otpUsed = true;
    record.sendStatus = 'verified';
    record.verificationTokenHash = String(body.tokenHash || '');
    record.tokenExpiresAt = now + TOKEN_TTL_MS;
    await this.state.storage.put('challenge', record);
    await this.scheduleChallengeCleanup(now);

    return doJson({
      ok: true,
      expiresInSeconds: Math.round(TOKEN_TTL_MS / 1000)
    });
  }

  async handleChallengeBeginSend(body, now) {
    const record = await this.state.storage.get('challenge');
    if (!record) {
      return doJson({ ok: false, error: 'Verification session not found. Please verify your Gmail first.' }, 404);
    }
    if (record.sendStatus === 'sent') {
      return doJson({ ok: false, error: 'This contact message has already been delivered.' }, 409);
    }
    if (record.email !== body.email) {
      return doJson({ ok: false, error: 'Email address does not match the verified Gmail address.' }, 403);
    }
    if (record.messageDigest !== body.messageDigest) {
      return doJson({ ok: false, error: 'Message content was modified after verification. Please re-verify your updated message.' }, 403);
    }
    if (record.sendStatus === 'sending') {
      return doJson({ ok: false, error: 'Message delivery is already in progress.' }, 409);
    }
    if (record.sendStatus !== 'verified' || !record.verificationTokenHash) {
      return doJson({ ok: false, error: 'Complete Gmail OTP verification before sending your message.' }, 403);
    }
    if (now > record.tokenExpiresAt) {
      record.sendStatus = 'expired';
      record.verificationTokenHash = '';
      await this.state.storage.put('challenge', record);
      return doJson({ ok: false, error: 'Verification session expired. Please verify your Gmail again.' }, 410);
    }

    if (!timingSafeEqualHex(record.verificationTokenHash, String(body.tokenHash || ''))) {
      return doJson({ ok: false, error: 'Invalid or expired verification token.' }, 403);
    }

    if (!record.sendStartedAt) record.sendStartedAt = new Date(now).toISOString();
    record.sendStatus = 'sending';
    await this.state.storage.put('challenge', record);
    await this.scheduleChallengeCleanup(now);
    return doJson({ ok: true, sentAt: record.sendStartedAt });
  }

  async handleChallengeCompleteSend(body, now) {
    const record = await this.state.storage.get('challenge');
    if (!record) return doJson({ ok: false }, 404);

    if (body.success) {
      const sentAt = String(body.sentAt || record.sendStartedAt || new Date(now).toISOString());
      await this.state.storage.put('challenge', {
        challengeId: record.challengeId,
        sendStatus: 'sent',
        sentAt
      });
      await this.scheduleChallengeCleanup(now);
      return doJson({ ok: true, sentAt });
    }

    record.sendFailures = (record.sendFailures || 0) + 1;
    if (record.sendFailures >= MAX_SEND_FAILURES) {
      record.sendStatus = 'failed';
      record.verificationTokenHash = '';
    } else {
      record.sendStatus = 'verified';
    }
    await this.state.storage.put('challenge', record);
    await this.scheduleChallengeCleanup(now);
    return doJson({ ok: false });
  }

  async scheduleChallengeCleanup(now) {
    if (typeof this.state.storage.setAlarm === 'function') {
      await this.state.storage.setAlarm(now + CHALLENGE_RETENTION_MS);
    }
  }

  async alarm() {
    await this.state.storage.delete('challenge');
  }
}
