import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import worker, { ContactOtpDurableObject } from './index.js';
import { validateGmailAddress } from './contact.js';

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function createMemoryDoNamespace() {
  const instances = new Map();
  return {
    idFromName(name) {
      return String(name);
    },
    get(id) {
      const key = String(id);
      if (!instances.has(key)) {
        const store = new Map();
        const state = {
          storage: {
            async get(k) { return store.has(k) ? structuredClone(store.get(k)) : undefined; },
            async put(k, v) { store.set(k, structuredClone(v)); },
            async delete(k) { return store.delete(k); }
          }
        };
        instances.set(key, new ContactOtpDurableObject(state, {}));
      }
      const instance = instances.get(key);
      return {
        fetch(url, init) {
          return instance.fetch(new Request(url, init));
        }
      };
    }
  };
}

function createEnv(clockRef = { now: 1_765_000_000_000 }) {
  return {
    ALLOWED_ORIGIN: 'https://testerscan.me',
    ADMIN_EMAIL: 'earlypajo@gmail.com',
    MAIL_FROM: 'TesterScan <no-reply@testerscan.me>',
    MAIL_API_KEY: 're_mock_test_key_only',
    OTP_PEPPER: 'test-otp-pepper-secret-0123456789',
    CONTACT_OTP_DO: createMemoryDoNamespace(),
    __now: () => clockRef.now
  };
}

function mockResend({ failAdminSend = false } = {}) {
  const sentEmails = [];
  globalThis.fetch = async (input, init = {}) => {
    const url = String(input);
    if (url === 'https://api.resend.com/emails') {
      const payload = JSON.parse(init.body || '{}');
      const isAdminDelivery = Array.isArray(payload.to) && payload.to.includes('earlypajo@gmail.com');
      sentEmails.push(payload);
      if (failAdminSend && isAdminDelivery) {
        return new Response(JSON.stringify({ message: 'Upstream failure' }), { status: 500 });
      }
      return new Response(JSON.stringify({ id: `email_${sentEmails.length}` }), { status: 200 });
    }
    throw new Error(`Unexpected outbound fetch to ${url}`);
  };
  return sentEmails;
}

function extractOtpFromEmail(emailPayload) {
  const match = /\b(\d{6})\b/.exec(emailPayload?.text || '');
  return match ? match[1] : '';
}

async function apiPost(path, body, env, ip = '203.0.113.50') {
  return worker.fetch(new Request(`https://worker.test${path}`, {
    method: 'POST',
    headers: {
      Origin: 'https://testerscan.me',
      'Content-Type': 'application/json',
      'cf-connecting-ip': ip
    },
    body: JSON.stringify(body)
  }), env, {});
}

const sampleForm = {
  fullName: 'Alice <Security> Tester',
  email: 'alice.tester@gmail.com',
  subject: 'Security question <test>',
  message: 'Hello administrator, this is a verified contact message from TesterScan.'
};

test('rejects Gmail usernames outside 6–30 characters and accepts a valid plus alias', () => {
  const tooShort = validateGmailAddress('ear@gmail.com');
  assert.equal(tooShort.valid, false);
  assert.equal(tooShort.error, 'Real @gmail.com usernames must be between 6 and 30 characters long.');

  const tooLong = validateGmailAddress(`${'a'.repeat(31)}@gmail.com`);
  assert.equal(tooLong.valid, false);
  assert.equal(tooLong.error, 'Real @gmail.com usernames must be between 6 and 30 characters long.');

  const plusAlias = validateGmailAddress('alice.tester+contact@gmail.com');
  assert.equal(plusAlias.valid, true);
  assert.equal(plusAlias.canonicalEmail, 'alicetester@gmail.com');
});

test('delivers OTP only to user Gmail, never returns OTP in API, verifies OTP, and delivers escaped admin email with Reply-To', async () => {
  const env = createEnv();
  const sentEmails = mockResend();

  const reqRes = await apiPost('/api/contact/request-otp', sampleForm, env);
  const reqBody = await reqRes.json();

  assert.equal(reqRes.status, 200);
  assert.equal(reqBody.success, true);
  assert.ok(reqBody.challengeId);
  assert.equal(reqRes.headers.get('Cache-Control'), 'no-store');

  // Exactly 1 email sent to user's Gmail, never to admin
  assert.equal(sentEmails.length, 1);
  assert.deepEqual(sentEmails[0].to, ['alice.tester@gmail.com']);
  assert.equal(sentEmails[0].to.includes('earlypajo@gmail.com'), false);

  const otp = extractOtpFromEmail(sentEmails[0]);
  assert.match(otp, /^\d{6}$/);
  assert.equal(JSON.stringify(reqBody).includes(otp), false);

  // Verify OTP
  const verifyRes = await apiPost('/api/contact/verify-otp', {
    challengeId: reqBody.challengeId,
    otp,
    ...sampleForm
  }, env);
  const verifyBody = await verifyRes.json();

  assert.equal(verifyRes.status, 200);
  assert.equal(verifyBody.verified, true);
  assert.ok(verifyBody.verificationToken);
  assert.equal(JSON.stringify(verifyBody).includes(otp), false);

  // Send message (attempting to override admin recipient must be ignored!)
  const sendRes = await apiPost('/api/contact/send', {
    challengeId: reqBody.challengeId,
    verificationToken: verifyBody.verificationToken,
    to: 'attacker@evil.test',
    adminEmail: 'attacker@evil.test',
    ...sampleForm
  }, env);
  const sendBody = await sendRes.json();

  assert.equal(sendRes.status, 200);
  assert.equal(sendBody.success, true);
  assert.equal(sendBody.requestId, reqBody.challengeId);

  assert.equal(sentEmails.length, 2);
  const adminEmail = sentEmails[1];
  assert.deepEqual(adminEmail.to, ['earlypajo@gmail.com']);
  assert.equal(adminEmail.reply_to, 'alice.tester@gmail.com');
  assert.equal(adminEmail.subject, `[TesterScan Contact] ${sampleForm.subject}`);
  assert.equal(adminEmail.html.includes('&lt;Security&gt;'), true);
  assert.equal(adminEmail.html.includes('<Security>'), false);
  assert.equal(adminEmail.text.includes(sampleForm.message), true);
  assert.equal(adminEmail.text.includes(reqBody.challengeId), true);
});

test('rejects invalid OTP, enforces 5-attempt lockout, and prevents OTP replay', async () => {
  const env = createEnv();
  const sentEmails = mockResend();

  const reqRes = await apiPost('/api/contact/request-otp', sampleForm, env);
  const { challengeId } = await reqRes.json();
  const realOtp = extractOtpFromEmail(sentEmails[0]);
  const wrongOtp = realOtp === '000000' ? '111111' : '000000';

  // 5 invalid attempts lock out the challenge
  for (let attempt = 1; attempt <= 5; attempt += 1) {
    const res = await apiPost('/api/contact/verify-otp', {
      challengeId,
      otp: wrongOtp,
      ...sampleForm
    }, env);
    assert.equal(res.status, attempt < 5 ? 400 : 429);
  }

  // Even the real OTP fails after 5 attempts
  const afterLockout = await apiPost('/api/contact/verify-otp', {
    challengeId,
    otp: realOtp,
    ...sampleForm
  }, env);
  assert.equal(afterLockout.status, 409);

  // Separate challenge: verify once then test OTP replay
  const env2 = createEnv();
  const emails2 = mockResend();
  const req2 = await (await apiPost('/api/contact/request-otp', sampleForm, env2)).json();
  const otp2 = extractOtpFromEmail(emails2[0]);

  const firstVerify = await apiPost('/api/contact/verify-otp', { challengeId: req2.challengeId, otp: otp2, ...sampleForm }, env2);
  assert.equal(firstVerify.status, 200);

  const replayVerify = await apiPost('/api/contact/verify-otp', { challengeId: req2.challengeId, otp: otp2, ...sampleForm }, env2);
  assert.equal(replayVerify.status, 409);
});

test('rejects expired OTP (>5m), enforces 60s resend cooldown, rejects email mismatch and message tampering', async () => {
  const clock = { now: 1_765_000_000_000 };
  const env = createEnv(clock);
  const sentEmails = mockResend();

  const reqRes = await apiPost('/api/contact/request-otp', sampleForm, env);
  const { challengeId } = await reqRes.json();
  const firstOtp = extractOtpFromEmail(sentEmails[0]);

  // Immediate resend within 60s blocked
  const earlyResend = await apiPost('/api/contact/request-otp', { ...sampleForm, challengeId }, env);
  assert.equal(earlyResend.status, 429);

  // Email mismatch during verify rejected
  const emailMismatchVerify = await apiPost('/api/contact/verify-otp', {
    challengeId,
    otp: firstOtp,
    ...sampleForm,
    email: 'other.person@gmail.com'
  }, env);
  assert.equal(emailMismatchVerify.status, 403);

  // Message alteration during verify rejected
  const tamperedMsgVerify = await apiPost('/api/contact/verify-otp', {
    challengeId,
    otp: firstOtp,
    ...sampleForm,
    message: 'Tampered message body that was not part of the original OTP challenge.'
  }, env);
  assert.equal(tamperedMsgVerify.status, 403);

  // Advance clock by 61s -> resend allowed
  clock.now += 61_000;
  const resendOk = await apiPost('/api/contact/request-otp', { ...sampleForm, challengeId }, env);
  assert.equal(resendOk.status, 200);
  assert.equal(sentEmails.length, 2);

  // Advance clock past 5-minute expiration -> expired
  clock.now += 301_000;
  const secondOtp = extractOtpFromEmail(sentEmails[1]);
  const expiredVerify = await apiPost('/api/contact/verify-otp', {
    challengeId,
    otp: secondOtp,
    ...sampleForm
  }, env);
  assert.equal(expiredVerify.status, 410);

  // Non-Gmail rejection
  const nonGmail = await apiPost('/api/contact/request-otp', {
    ...sampleForm,
    email: 'user@yahoo.com'
  }, env);
  assert.equal(nonGmail.status, 400);
});

test('prevents message alteration after verification, token replay, concurrent duplicate sends, and reports provider failures accurately', async () => {
  const env = createEnv();
  const sentEmails = mockResend();

  const { challengeId } = await (await apiPost('/api/contact/request-otp', sampleForm, env)).json();
  const otp = extractOtpFromEmail(sentEmails[0]);
  const { verificationToken } = await (await apiPost('/api/contact/verify-otp', {
    challengeId,
    otp,
    ...sampleForm
  }, env)).json();

  // Alteration after verification rejected
  const alteredSend = await apiPost('/api/contact/send', {
    challengeId,
    verificationToken,
    ...sampleForm,
    subject: 'Altered Subject'
  }, env);
  assert.equal(alteredSend.status, 403);

  // Concurrent duplicate sends: only 1 succeeds
  const [r1, r2] = await Promise.all([
    apiPost('/api/contact/send', { challengeId, verificationToken, ...sampleForm }, env),
    apiPost('/api/contact/send', { challengeId, verificationToken, ...sampleForm }, env)
  ]);
  const statuses = [r1.status, r2.status].sort((a, b) => a - b);
  assert.deepEqual(statuses, [200, 409]);
  assert.equal(sentEmails.filter((e) => e.to.includes('earlypajo@gmail.com')).length, 1);

  // Replay after completion rejected
  const replaySend = await apiPost('/api/contact/send', { challengeId, verificationToken, ...sampleForm }, env);
  assert.equal(replaySend.status, 409);

  // Provider failure on send returns 502 error (never reports fake success)
  const failEnv = createEnv();
  const failEmails = mockResend({ failAdminSend: true });
  const c2 = await (await apiPost('/api/contact/request-otp', sampleForm, failEnv)).json();
  const otp2 = extractOtpFromEmail(failEmails[0]);
  const v2 = await (await apiPost('/api/contact/verify-otp', { challengeId: c2.challengeId, otp: otp2, ...sampleForm }, failEnv)).json();

  const failedSend = await apiPost('/api/contact/send', {
    challengeId: c2.challengeId,
    verificationToken: v2.verificationToken,
    ...sampleForm
  }, failEnv);
  const failedBody = await failedSend.json();
  assert.equal(failedSend.status, 502);
  assert.equal(failedBody.success, false);
});
