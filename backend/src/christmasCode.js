import { generateSixDigitCode, hmacHex } from './auth.js';

const fail = (status, error) => ({ status, body: { success: false, error } });
const lifetime = 300000;

// Only a successfully consumed code returns null and allows the caller to grant access.
export async function verifyChristmasCode(request, env, user, { plan, token, code, challenge }) {
  const secret = env.TURNSTILE_SECRET_KEY;
  const mail = env.MAIL_API_KEY || env.RESEND_API_KEY;
  const pepper = env.OTP_PEPPER;
  if (!user.emailVerified || !user.email) return fail(403, 'Verify your account email first.');
  if (!pepper || pepper.length < 32) return fail(503, 'Verification is unavailable. Please try again later.');
  const digest = (id, value) => hmacHex(pepper, JSON.stringify(['christmas', user.id, user.email, plan, id, value]));
  if (challenge) {
    if (typeof challenge !== 'string' || typeof code !== 'string' || !/^\d{6}$/.test(code)) {
      return fail(400, 'Enter the six-digit code.');
    }
    const hash = await digest(challenge, code);
    const now = Date.now();
    const row = await env.DB.prepare(`
      UPDATE christmas_codes SET attempts = attempts + 1,
        consumed = CASE WHEN digest = ? THEN ? ELSE NULL END
      WHERE user_id = ? AND plan = ? AND challenge = ? AND consumed IS NULL
        AND attempts < 5 AND issued > ? RETURNING consumed
    `).bind(hash, now, user.id, plan, challenge, now - lifetime).first();
    if (!row) return fail(410, 'Code expired or already used. Request a new code.');
    return row.consumed ? null : fail(400, 'Incorrect code. Check your email and try again.');
  }
  if (typeof token !== 'string' || !token || token.length > 2048) return fail(403, 'Complete verification first.');
  const local = ['localhost', '127.0.0.1'].includes(new URL(request.url).hostname);
  const testing = local && secret === '1x0000000000000000000000000000000AA';
  if (!secret || !mail || (!local && /^\dx000000/.test(secret))) return fail(503, 'Verification is unavailable.');
  try {
    const result = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST', body: new URLSearchParams({ secret, response: token }), signal: AbortSignal.timeout(8000)
    });
    const check = await result.json();
    if (!result.ok || check.success !== true || (!testing && (check.action !== 'christmas_' + plan ||
      check.hostname !== new URL(request.headers.get('Origin')).hostname))) {
      return fail(403, 'Please complete the Cloudflare check again.');
    }
    const id = crypto.randomUUID();
    const otp = generateSixDigitCode();
    const now = Date.now();
    const saved = await env.DB.prepare(`
      INSERT INTO christmas_codes (user_id, plan, challenge, digest, issued) VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(user_id, plan) DO UPDATE SET challenge=excluded.challenge, digest=excluded.digest,
        issued=excluded.issued, attempts=0, consumed=NULL WHERE christmas_codes.issued <= ?
    `).bind(user.id, plan, id, await digest(id, otp), now, now - 60000).run();
    if (!saved.meta.changes) return fail(429, 'Wait one minute between code requests.');
    const name = plan === 'max' ? 'Max' : 'Pro';
    const sent = await fetch('https://api.resend.com/emails', {
      method: 'POST', headers: { Authorization: 'Bearer ' + mail, 'Content-Type': 'application/json' },
      body: JSON.stringify({
        from: env.MAIL_FROM || 'TesterScan <noreply@testerscan.me>', to: [user.email],
        subject: 'Verify your TesterScan ' + name + ' Christmas pass',
        text: `Your TesterScan ${name} activation code is ${otp}. It expires in 5 minutes. Your total is ₱0. Never share this code. Ignore this email if you did not request it.`
      }), signal: AbortSignal.timeout(10000)
    });
    if (!sent.ok || !(await sent.json()).id) return fail(502, 'Could not send your code. Retry in one minute.');
    return { status: 200, body: { success: true, challenge: id } };
  } catch {
    return fail(503, 'Verification unavailable. Please try again in one minute.');
  }
}
