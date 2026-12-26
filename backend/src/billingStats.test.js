import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import worker from './index.js';
import { parsePaymentSms, verifyPaidAccess } from './billing.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function createD1FromMigrations() {
  const sqlite = new DatabaseSync(':memory:');
  const migrationsDir = path.resolve(__dirname, '../migrations');
  for (const file of ['0001_initial.sql', '0003_google_profile.sql', '0006_qr_payments_and_stats.sql', '0007_user_assessments.sql', '0008_welcome_email.sql', '0009_christmas_passes.sql', '0010_christmas_verification.sql']) {
    const sqlPath = path.join(migrationsDir, file);
    if (fs.existsSync(sqlPath)) {
      sqlite.exec(fs.readFileSync(sqlPath, 'utf8'));
    }
  }

  sqlite.exec(fs.readFileSync(path.join(migrationsDir, '0011_promo_consent.sql'), 'utf8'));
  function makeStatement(sql, boundArgs = []) {
    return {
      bind(...args) {
        return makeStatement(sql, args);
      },
      async first() {
        const stmt = sqlite.prepare(sql);
        const row = stmt.get(...boundArgs);
        return row === undefined ? null : { ...row };
      },
      async all() {
        const stmt = sqlite.prepare(sql);
        const rows = stmt.all(...boundArgs).map((row) => ({ ...row }));
        return { results: rows, success: true };
      },
      async run() {
        const stmt = sqlite.prepare(sql);
        const info = stmt.run(...boundArgs);
        return {
          success: true,
          meta: {
            changes: Number(info.changes || 0),
            last_row_id: Number(info.lastInsertRowid || 0)
          }
        };
      }
    };
  }

  return {
    sqlite,
    prepare(sql) {
      return makeStatement(sql);
    },
    async batch(statements) {
      const results = [];
      for (const stmt of statements) results.push(await stmt.run());
      return results;
    }
  };
}

test('promo emails require explicit per-account consent and allow withdrawal', async () => {
  const db = createD1FromMigrations();
  const rawToken = 'promo_test_session_token_eeeeeeeeeeeeeeeeeeeeeeeeeeee';
  await seedSignedInUser(db, { id: 'alice', email: 'alice@example.com', displayName: 'Alice', rawToken });
  const send = (optedIn, userId = 'alice', token = rawToken) => worker.fetch(new Request('https://api.testerscan.me/api/auth/promo', {
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', Cookie: `__Host-testerscan_session=${token}` },
    ...(optedIn === undefined ? {} : { method: 'POST', body: JSON.stringify({ optedIn, userId }) })
  }), { DB: db, ALLOWED_ORIGIN: 'https://testerscan.me' }, {});
  assert.equal((await (await send()).json()).optedIn, false);
  assert.equal((await send(true, 'alice', '')).status, 401);
  assert.equal((await send(true, 'bob')).status, 409);
  assert.equal((await send('false')).status, 400);
  assert.equal(await db.prepare('SELECT * FROM promo_consent').first(), null);
  assert.equal((await send(true)).status, 200);
  assert.equal((await (await send()).json()).optedIn, true);
  assert.equal((await db.prepare('SELECT email FROM promo_subscribers').first()).email, 'alice@example.com');
  assert.equal((await send(false)).status, 200);
  assert.equal(await db.prepare('SELECT * FROM promo_subscribers').first(), null);
  assert.ok((await db.prepare('SELECT opted_out_at FROM promo_consent').first()).opted_out_at);
});

function createKv() {
  const store = new Map();
  return {
    async get(k) { return store.get(k) || null; },
    async put(k, v) { store.set(k, v); },
    async delete(k) { store.delete(k); }
  };
}

test('parsePaymentSms parses GCash and Maya received SMS and ignores balance/outgoing messages', () => {
  const gcash = parsePaymentSms({
    sender: 'GCash',
    message: 'You have received PHP 58.47 of GCash from JUAN DELA CRUZ 09171234567. Your new balance is PHP 2,450.10. Ref. No. 9012345678901.'
  });
  assert.deepEqual(gcash, { ok: true, provider: 'GCash', amount: 58.47, referenceNo: '9012345678901' });

  const maya = parsePaymentSms({
    sender: 'Maya',
    message: 'You received PHP 290.83 from MARIA SANTOS via QR Ph. Ref No: MAYA-99887766. Current balance: PHP 10,000.00.'
  });
  assert.deepEqual(maya, { ok: true, provider: 'Maya', amount: 290.83, referenceNo: 'MAYA-99887766' });

  const outgoing = parsePaymentSms({
    sender: 'GCash',
    message: 'You have sent PHP 58.47 to SOMEONE. Ref. No. 111222333.'
  });
  assert.equal(outgoing.ok, false);
  assert.equal(outgoing.reason, 'outgoing_transfer');

  const wrongSender = parsePaymentSms({
    sender: '+639171234567',
    message: 'You have received PHP 58.47. Ref. No. 999888777.'
  });
  assert.equal(wrongSender.ok, false);
  assert.equal(wrongSender.reason, 'unsupported_sender');
});

test('QR payment end-to-end: create-order -> sms-webhook match -> order-status paid -> Resend email', async () => {
  const db = createD1FromMigrations();
  const sentEmails = [];
  globalThis.fetch = async (input, options = {}) => {
    const url = String(input);
    if (url === 'https://api.resend.com/emails') {
      sentEmails.push({
        auth: options.headers?.Authorization,
        body: JSON.parse(options.body)
      });
      return new Response(JSON.stringify({ id: 'email_test_123' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    throw new Error(`Unexpected outbound fetch: ${url}`);
  };

  const env = {
    ALLOWED_ORIGIN: 'https://testerscan.me',
    DB: db,
    WEBHOOK_SECRET: 'super-secret-sms-token-32-chars-ok',
    RESEND_API_KEY: 're_test_payment_key'
  };

  // 1. Create order for Pro (base ₱58)
  const createRes = await worker.fetch(new Request('https://worker.test/api/create-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'buyer@example.com', plan: 'pro' })
  }), env, {});
  const created = await createRes.json();
  assert.equal(createRes.status, 200);
  assert.equal(created.success, true);
  assert.equal(created.qrUrl, '/qr/payment-qr.png');
  assert.ok(created.exactAmount > 58 && created.exactAmount < 59, `Unexpected amount ${created.exactAmount}`);

  // 2. Pending status check
  const pendingRes = await worker.fetch(new Request(`https://worker.test/api/order-status?orderId=${created.orderId}`, {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me' }
  }), env, {});
  const pending = await pendingRes.json();
  assert.equal(pendingRes.status, 200);
  assert.equal(pending.status, 'pending');

  // 3. Reject invalid webhook secret with 401
  const badWebhookRes = await worker.fetch(new Request('https://worker.test/api/sms-webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': 'wrong-secret' },
    body: JSON.stringify({ sender: 'GCash', message: `You have received PHP ${created.formattedAmount}. Ref. No. 555666777.` })
  }), env, {});
  assert.equal(badWebhookRes.status, 401);

  // 4. Valid GCash SMS webhook matches order, upgrades user for 30 days, sends Resend email
  const webhookRes = await worker.fetch(new Request('https://worker.test/api/sms-webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': env.WEBHOOK_SECRET },
    body: JSON.stringify({
      sender: 'GCash',
      message: `You have received PHP ${created.formattedAmount} of GCash from JUAN. Your new balance is PHP 5,000.00. Ref. No. 889900112233.`
    })
  }), env, {});
  const webhookData = await webhookRes.json();
  assert.equal(webhookRes.status, 200);
  assert.equal(webhookData.matched, true);
  assert.equal(webhookData.orderId, created.orderId);
  assert.equal(webhookData.plan, 'pro');
  assert.equal(webhookData.emailSent, true);

  // 5. Verify order status is now paid (and hides referenceNo without valid orderToken!)
  const unauthStatusRes = await worker.fetch(new Request(`https://worker.test/api/order-status?orderId=${created.orderId}`, {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me' }
  }), env, {});
  const unauthStatus = await unauthStatusRes.json();
  assert.equal(unauthStatus.status, 'paid');
  assert.equal(unauthStatus.referenceNo, undefined);

  const paidRes = await worker.fetch(new Request(`https://worker.test/api/order-status?orderId=${created.orderId}&token=${created.orderToken}`, {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me' }
  }), env, {});
  const paid = await paidRes.json();
  assert.equal(paid.status, 'paid');
  assert.equal(paid.referenceNo, '889900112233');

  const userRow = db.sqlite.prepare('SELECT email, plan, plan_expires_at FROM users WHERE email = ?').get('buyer@example.com');
  assert.equal(userRow.plan, 'pro');
  assert.ok(userRow.plan_expires_at);

  // 6. Verify Resend email content
  assert.equal(sentEmails.length, 1);
  assert.equal(sentEmails[0].auth, 'Bearer re_test_payment_key');
  assert.match(sentEmails[0].body.from, /noreply@testerscan\.me/i);
  assert.deepEqual(sentEmails[0].body.to, ['buyer@example.com']);
  assert.match(sentEmails[0].body.text, /889900112233/);
  assert.match(sentEmails[0].body.text, /Cloudflare/i);
});

test('wrong centavos fallback: unmatched SMS -> unclaimed_payments -> claim-reference upgrades order', async () => {
  const db = createD1FromMigrations();
  const sentEmails = [];
  globalThis.fetch = async (input, options = {}) => {
    if (String(input) === 'https://api.resend.com/emails') {
      sentEmails.push(JSON.parse(options.body));
      return new Response(JSON.stringify({ id: 'email_claim_456' }), { status: 200 });
    }
    throw new Error(`Unexpected fetch ${input}`);
  };

  const env = {
    ALLOWED_ORIGIN: 'https://testerscan.me',
    DB: db,
    WEBHOOK_SECRET: 'claim-webhook-secret-value-123456',
    RESEND_API_KEY: 're_test_claim_key'
  };

  // Create Max order (base ₱290)
  const createRes = await worker.fetch(new Request('https://worker.test/api/create-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'maxuser@example.com', plan: 'max' })
  }), env, {});
  const created = await createRes.json();
  assert.equal(createRes.status, 200);
  assert.ok(created.exactAmount > 290 && created.exactAmount < 291);

  // User accidentally sends rounded ₱290.00 instead of exact centavos
  const smsRes = await worker.fetch(new Request('https://worker.test/api/sms-webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': env.WEBHOOK_SECRET },
    body: JSON.stringify({
      sender: 'Maya',
      message: 'You received PHP 290.00 via QR Ph. Ref. No. MAYA777666555.'
    })
  }), env, {});
  const smsData = await smsRes.json();
  assert.equal(smsRes.status, 200);
  assert.equal(smsData.matched, false);
  assert.equal(smsData.unclaimed, true);

  // Underpayment ref (₱50.00) must be rejected for Max (base ₱290)
  await worker.fetch(new Request('https://worker.test/api/sms-webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': env.WEBHOOK_SECRET },
    body: JSON.stringify({
      sender: 'GCash',
      message: 'You have received PHP 50.00 of GCash. Ref. No. LOW111222.'
    })
  }), env, {});

  // Forged claim without valid orderToken must be rejected with 403
  const forgedClaimRes = await worker.fetch(new Request('https://worker.test/api/claim-reference', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ orderId: created.orderId, referenceNo: 'MAYA777666555' })
  }), env, {});
  assert.equal(forgedClaimRes.status, 403);

  const lowClaimRes = await worker.fetch(new Request('https://worker.test/api/claim-reference', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ orderId: created.orderId, referenceNo: 'LOW111222', orderToken: created.orderToken })
  }), env, {});
  assert.equal(lowClaimRes.status, 400);

  // Valid claim with MAYA777666555 unlocks Max, removes from unclaimed_payments, sends email
  const claimRes = await worker.fetch(new Request('https://worker.test/api/claim-reference', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ orderId: created.orderId, referenceNo: 'MAYA777666555', orderToken: created.orderToken })
  }), env, {});
  const claimData = await claimRes.json();
  assert.equal(claimRes.status, 200);
  assert.equal(claimData.status, 'paid');
  assert.equal(claimData.plan, 'max');
  assert.equal(claimData.emailSent, true);

  // Guessing paid Max orderId without orderToken must be rejected on /api/secret-scan (403)
  const hijackScanRes = await worker.fetch(new Request('https://worker.test/api/secret-scan', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ url: 'https://example.org', authorized: true, orderId: created.orderId })
  }), env, {});
  assert.equal(hijackScanRes.status, 403);

  const remainingUnclaimed = db.sqlite.prepare('SELECT * FROM unclaimed_payments WHERE reference_no = ?').get('MAYA777666555');
  assert.equal(remainingUnclaimed, undefined);
  assert.equal(sentEmails.length, 1);
  assert.match(sentEmails[0].text, /MAYA777666555/);
  assert.match(sentEmails[0].text, /JavaScript/i);
});

test('hero stats anti-bot filtering, daily SHA-256 deduplication, and domains_scanned increment only on successful scan', async () => {
  const db = createD1FromMigrations();
  const kv = createKv();
  const env = { ALLOWED_ORIGIN: 'https://testerscan.me', DB: db, SCAN_LIMITS: kv };

  // 1. Bot UAs do NOT increment visitors
  for (const botUa of ['Googlebot/2.1', 'curl/8.4.0', 'Python-urllib/3.11', 'PostmanRuntime/7.36', 'HeadlessChrome/125.0']) {
    const res = await worker.fetch(new Request('https://worker.test/api/stats/visit', {
      method: 'POST',
      headers: { Origin: 'https://testerscan.me', 'User-Agent': botUa, 'CF-Connecting-IP': '198.51.100.10' }
    }), env, {});
    const data = await res.json();
    assert.equal(res.status, 200);
    assert.equal(data.visitors, 0);
  }

  // 2. Real human browser increments once per day (deduped on repeat)
  const humanHeaders = {
    Origin: 'https://testerscan.me',
    'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/126.0.0.0 Safari/537.36',
    'CF-Connecting-IP': '203.0.113.55'
  };
  const visit1 = await (await worker.fetch(new Request('https://worker.test/api/stats/visit', {
    method: 'POST',
    headers: humanHeaders
  }), env, {})).json();
  assert.equal(visit1.visitors, 1);

  const visit2 = await (await worker.fetch(new Request('https://worker.test/api/stats/visit', {
    method: 'POST',
    headers: humanHeaders
  }), env, {})).json();
  assert.equal(visit2.visitors, 1, 'Same IP+UA+day must not double count');

  // Verify raw IP is NOT stored in daily_visitors
  const storedVisitor = db.sqlite.prepare('SELECT visitor_hash FROM daily_visitors LIMIT 1').get();
  assert.equal(storedVisitor.visitor_hash.length, 64);
  assert.equal(storedVisitor.visitor_hash.includes('203.0.113.55'), false);

  // Different IP counts as a 2nd visitor
  const visit3 = await (await worker.fetch(new Request('https://worker.test/api/stats/visit', {
    method: 'POST',
    headers: { ...humanHeaders, 'CF-Connecting-IP': '203.0.113.56' }
  }), env, {})).json();
  assert.equal(visit3.visitors, 2);

  // 3. Unauthenticated scan must be rejected with 401 and NOT increment domains_scanned
  const unauthScan = await worker.fetch(new Request('https://worker.test/api/assess', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', 'cf-connecting-ip': '203.0.113.55' },
    body: JSON.stringify({ url: 'https://example.org', authorized: true })
  }), env, {});
  assert.equal(unauthScan.status, 401);

  const statsUserToken = 'stats_user_session_token_eeeeeeeeeeeeeeeeeeeeeeeeee';
  await seedSignedInUser(db, { id: 'usr_stats', email: 'stats@gmail.com', displayName: 'Stats Tester', rawToken: statsUserToken });

  // Failed/unauthorized scan does NOT increment domains_scanned
  const failedScan = await worker.fetch(new Request('https://worker.test/api/assess', {
    method: 'POST',
    headers: {
      Origin: 'https://testerscan.me',
      'Content-Type': 'application/json',
      Cookie: `__Host-testerscan_session=${statsUserToken}`,
      'cf-connecting-ip': '203.0.113.55'
    },
    body: JSON.stringify({ url: 'https://example.org', authorized: false })
  }), env, {});
  assert.equal(failedScan.status, 400);

  let stats = await (await worker.fetch(new Request('https://worker.test/api/stats', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me' }
  }), env, {})).json();
  assert.equal(stats.domainsScanned, 0);

  // 4. Successful authenticated real scan increments domains_scanned by 1
  globalThis.fetch = async (input) => {
    const url = new URL(input);
    if (url.hostname === 'cloudflare-dns.com') {
      const type = url.searchParams.get('type');
      const answer = type === 'A' ? [{ type: 1, data: '93.184.216.34' }] : [];
      return new Response(JSON.stringify({ Status: 0, Answer: answer }), {
        status: 200,
        headers: { 'Content-Type': 'application/dns-json' }
      });
    }
    return new Response(null, { status: 200, headers: { 'Strict-Transport-Security': 'max-age=31536000' } });
  };

  const okScan = await worker.fetch(new Request('https://worker.test/api/assess', {
    method: 'POST',
    headers: {
      Origin: 'https://testerscan.me',
      'Content-Type': 'application/json',
      Cookie: `__Host-testerscan_session=${statsUserToken}`,
      'cf-connecting-ip': '203.0.113.55'
    },
    body: JSON.stringify({ url: 'https://example.org', authorized: true })
  }), env, {});
  assert.equal(okScan.status, 200);

  stats = await (await worker.fetch(new Request('https://worker.test/api/stats', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me' }
  }), env, {})).json();
  assert.equal(stats.visitors, 2);
  assert.equal(stats.domainsScanned, 1);
});

test('strict server-side 403 gating across Free, Pro, and Max scans, AI prompts, markdown exports, and ZIP bundles', async () => {
  const db = createD1FromMigrations();
  const kv = createKv();
  const env = {
    ALLOWED_ORIGIN: 'https://testerscan.me',
    DB: db,
    SCAN_LIMITS: kv,
    WEBHOOK_SECRET: 'max-secret-scan-webhook-key-987654'
  };

  const baseReport = {
    id: 'rep-gate-1',
    host: 'app.example.org',
    url: 'https://app.example.org/',
    assessedAt: '2026-12-10T10:00:00Z',
    risk: 'Medium',
    http: {
      httpsAvailable: true,
      httpRedirectsToHttps: true,
      httpRedirects: [{ status: 301, from: 'http://app.example.org/', to: 'https://app.example.org/' }],
      headers: [
        { name: 'strict-transport-security', value: '' },
        { name: 'content-security-policy', value: '' }
      ]
    },
    dns: { a: ['93.184.216.34'], aaaa: [], ns: ['ns1.cloudflare.com.'], mx: [], caa: [] },
    issues: [{ id: 'csp-missing', severity: 'Medium', category: 'Browser protections', title: 'CSP missing', recommendation: 'Use Report-Only CSP.' }]
  };

  // 1. Free / unpaid user MUST receive 403 Forbidden on ALL Pro/Max endpoints
  for (const [endpoint, body] of [
    ['/api/secret-scan', { url: 'https://app.example.org/', authorized: true }],
    ['/api/max-audit', { url: 'https://app.example.org/', authorized: true, report: baseReport }],
    ['/api/reports/ai-prompt', { report: baseReport, tier: 'pro' }],
    ['/api/reports/ai-prompt', { report: baseReport, tier: 'max' }],
    ['/api/reports/export', { report: baseReport, tier: 'pro' }],
    ['/api/reports/export', { report: baseReport, tier: 'max' }],
    ['/api/reports/bundle', { report: baseReport }]
  ]) {
    const res = await worker.fetch(new Request(`https://worker.test${endpoint}`, {
      method: 'POST',
      headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }), env, {});
    const data = await res.json();
    assert.equal(res.status, 403, `Free user should get 403 on ${endpoint}`);
    assert.equal(data.upgradeRequired, true);
  }

  // Mock target site + DNS + CT log for Pro & Max paid tests
  const fakeStripeKey = 'sk_live_' + 'Qw8Er5Ty2Ui9Op4As7Df6Gh1Jk3Lm0Zx';
  globalThis.fetch = async (input) => {
    const url = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    if (url.hostname === 'cloudflare-dns.com') {
      const name = url.searchParams.get('name');
      const type = url.searchParams.get('type');
      let answer = [];
      if (type === 'A') answer = [{ type: 1, data: '93.184.216.34' }];
      if (type === 'TXT' && name === 'app.example.org') answer = [{ type: 16, data: '"v=spf1 include:_spf.google.com ~all"' }];
      if (type === 'TXT' && name === '_dmarc.app.example.org') answer = [{ type: 16, data: '"v=DMARC1; p=quarantine; rua=mailto:dmarc@app.example.org"' }];
      return new Response(JSON.stringify({ Status: 0, Answer: answer }), {
        status: 200,
        headers: { 'Content-Type': 'application/dns-json' }
      });
    }
    if (url.hostname === 'crt.sh') {
      return new Response(JSON.stringify([
        {
          issuer_name: "C=US, O=Let's Encrypt, CN=E6",
          common_name: 'app.example.org',
          name_value: 'app.example.org',
          not_before: '2026-11-01T00:00:00',
          not_after: '2027-02-01T00:00:00'
        }
      ]), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }
    if (url.hostname === 'app.example.org' && url.pathname === '/') {
      return new Response('<!doctype html><html><head><script type="module" src="/assets/index.js"></script></head><body></body></html>', {
        status: 200,
        headers: { 'Content-Type': 'text/html; charset=utf-8' }
      });
    }
    if (url.hostname === 'app.example.org' && url.pathname === '/assets/index.js') {
      return new Response(`const stripeSecret = "${fakeStripeKey}"; fetch("/api/v1/billing/status");`, {
        status: 200,
        headers: { 'Content-Type': 'application/javascript; charset=utf-8' }
      });
    }
    if (url.hostname === 'app.example.org' && url.pathname === '/assets/index.js.map') {
      return new Response(JSON.stringify({ version: 3, sources: ['src/index.js'], mappings: 'AAAA' }), {
        status: 200,
        headers: { 'Content-Type': 'application/json' }
      });
    }
    if (url.hostname === 'app.example.org' && url.pathname === '/robots.txt') {
      return new Response('User-agent: *\nDisallow: /admin\n', { status: 200, headers: { 'Content-Type': 'text/plain' } });
    }
    if (url.hostname === 'app.example.org' && url.pathname === '/sitemap.xml') {
      return new Response('<urlset><url><loc>https://app.example.org/</loc></url></urlset>', { status: 200, headers: { 'Content-Type': 'application/xml' } });
    }
    if (url.hostname === 'app.example.org' && (url.pathname === '/login' || url.pathname === '/api')) {
      return new Response('ok', { status: 200, headers: { 'Content-Type': 'text/html' } });
    }
    throw new Error(`Unexpected outbound request: ${url.href}`);
  };

  // 2. Paid Pro user unlocks Pro scan/prompt/pro.md (auto-executing frontendScan!) but gets 403 on Max endpoints
  const proCreated = await (await worker.fetch(new Request('https://worker.test/api/create-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'proonly@example.com', plan: 'pro' })
  }), env, {})).json();

  await worker.fetch(new Request('https://worker.test/api/sms-webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': env.WEBHOOK_SECRET },
    body: JSON.stringify({
      sender: 'GCash',
      message: `You have received PHP ${proCreated.formattedAmount} of GCash. Ref. No. PROONLY112233.`
    })
  }), env, {});

  // Pro export with NO pre-run secretScan -> server auto-runs frontendScan (never Pending/Not run)
  const proExportRes = await worker.fetch(new Request('https://worker.test/api/reports/export', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      report: baseReport,
      tier: 'pro',
      orderId: proCreated.orderId,
      orderToken: proCreated.orderToken
    })
  }), env, {});
  const proExport = await proExportRes.json();
  assert.equal(proExportRes.status, 200);
  assert.equal(proExport.plan, 'Pro');
  assert.match(proExport.markdown, /^# TesterScan Pro Security & Remediation Report — app\.example\.org/m);
  assert.doesNotMatch(proExport.markdown, /Pending|Not run/i);
  assert.match(proExport.markdown, /Content-Security-Policy-Report-Only/);
  assert.match(proExport.markdown, /sk_live_\*{12}m0Zx/);
  assert.equal(proExport.markdown.includes(fakeStripeKey), false);

  // Pro user is strictly blocked (403) from Max-exclusive audit, max.md export, and .zip bundle
  for (const [endpoint, body] of [
    ['/api/max-audit', { url: 'https://app.example.org/', authorized: true, report: baseReport, orderId: proCreated.orderId, orderToken: proCreated.orderToken }],
    ['/api/reports/export', { report: baseReport, tier: 'max', orderId: proCreated.orderId, orderToken: proCreated.orderToken }],
    ['/api/reports/bundle', { report: baseReport, orderId: proCreated.orderId, orderToken: proCreated.orderToken }]
  ]) {
    const blocked = await worker.fetch(new Request(`https://worker.test${endpoint}`, {
      method: 'POST',
      headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    }), env, {});
    assert.equal(blocked.status, 403, `Pro user should get 403 on Max-only ${endpoint}`);
  }

  // 3. Paid Max user unlocks live secret scan, max.md (zero Pro branding), Max AI prompt, and 9-file .zip bundle
  const maxCreated = await (await worker.fetch(new Request('https://worker.test/api/create-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'maxbuyer@example.com', plan: 'max' })
  }), env, {})).json();

  await worker.fetch(new Request('https://worker.test/api/sms-webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': env.WEBHOOK_SECRET },
    body: JSON.stringify({
      sender: 'Maya',
      message: `You received PHP ${maxCreated.formattedAmount} via QR Ph. Ref. No. MAXLIVE445566.`
    })
  }), env, {});

  const maxScanRes = await worker.fetch(new Request('https://worker.test/api/secret-scan', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', 'cf-connecting-ip': '203.0.113.88' },
    body: JSON.stringify({
      url: 'https://app.example.org/',
      authorized: true,
      orderId: maxCreated.orderId,
      orderToken: maxCreated.orderToken
    })
  }), env, {});
  const maxScanData = await maxScanRes.json();
  assert.equal(maxScanRes.status, 200);
  assert.equal(maxScanData.secretScan.summary.jsFilesInspected, 1);
  assert.equal(JSON.stringify(maxScanData).includes(fakeStripeKey), false, 'Raw secret must remain masked');

  const maxExportRes = await worker.fetch(new Request('https://worker.test/api/reports/export', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      report: baseReport,
      tier: 'max',
      orderId: maxCreated.orderId,
      orderToken: maxCreated.orderToken
    })
  }), env, {});
  const maxExport = await maxExportRes.json();
  assert.equal(maxExportRes.status, 200);
  assert.equal(maxExport.plan, 'Max');
  assert.match(maxExport.markdown, /^# TesterScan Max Security & Remediation Report — app\.example\.org/m);
  assert.doesNotMatch(maxExport.markdown, /\bPro\b/);
  assert.doesNotMatch(maxExport.markdown, /Pending|Not run/i);
  assert.match(maxExport.markdown, /Executive Summary & Security Score/);
  assert.match(maxExport.markdown, /\/assets\/index\.js\.map/);
  assert.match(maxExport.markdown, /Let's Encrypt/);
  assert.match(maxExport.markdown, /v=spf1 include:_spf\.google\.com ~all/);
  assert.match(maxExport.markdown, /gitleaks\/gitleaks-action@v2/);
  assert.match(maxExport.markdown, /verify-headers\.sh/);

  const zipRes = await worker.fetch(new Request('https://worker.test/api/reports/bundle', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      report: baseReport,
      orderId: maxCreated.orderId,
      orderToken: maxCreated.orderToken
    })
  }), env, {});
  assert.equal(zipRes.status, 200);
  assert.equal(zipRes.headers.get('Content-Type'), 'application/zip');
  const zipBytes = new Uint8Array(await zipRes.arrayBuffer());
  assert.equal(zipBytes[0], 0x50);
  assert.equal(zipBytes[1], 0x4b);
  const zipListing = new TextDecoder('latin1').decode(zipBytes);
  for (const requiredFile of ['max-report.md', 'vercel.json', '_headers', 'nginx.conf', '.htaccess', 'cloudflare-setup.txt', '.github/workflows/secret-scan.yml', '.pre-commit-config.yaml', 'verify-headers.sh']) {
    assert.ok(zipListing.includes(requiredFile), `ZIP bundle missing ${requiredFile}`);
  }
});

async function sha256HexTest(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

async function seedSignedInUser(db, { id, email, displayName, rawToken }) {
  const tokenHash = await sha256HexTest(rawToken);
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  await db.prepare(`INSERT INTO users (id, email, display_name, email_verified) VALUES (?, ?, ?, 1)`)
    .bind(id, email, displayName).run();
  await db.prepare(`INSERT INTO auth_identities (id, user_id, provider, provider_subject, provider_email) VALUES (?, ?, 'email', ?, ?)`)
    .bind(`ident-${id}`, id, email, email).run();
  await db.prepare(`INSERT INTO auth_sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)`)
    .bind(tokenHash, id, expiresAt).run();
}

test('Christmas production pricing and checkout follow Manila time and block stale paid orders', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-11-30T15:59:59Z') });
  const db = createD1FromMigrations();
  const origin = 'https://testerscan.me';
  const api = 'https://api.testerscan.me';
  const env = { DB: db, ALLOWED_ORIGIN: origin, CHRISTMAS_OFFER: 'enabled' };
  const headers = { Origin: origin, 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'same-site' };
  async function prices() {
    const res = await worker.fetch(new Request(api + '/api/billing/config', { headers }), env);
    const { subscriptionPlans: plans } = await res.json();
    return [plans.pro.price, plans.max.price, plans.pro.usdPrice, plans.max.usdPrice];
  }
  const normal = ['58', '290', '1.00', '5.00'];
  assert.deepEqual(await prices(), normal);
  t.mock.timers.tick(1000);
  assert.deepEqual(await prices(), ['0', '0', '0.00', '0.00']);
  const preflight = await worker.fetch(new Request(api + '/api/billing/christmas', {
    method: 'OPTIONS', headers: { ...headers, 'Access-Control-Request-Method': 'POST' }
  }), env);
  assert.equal(preflight.status, 204);
  assert.equal(preflight.headers.get('Access-Control-Allow-Origin'), origin);
  assert.equal(preflight.headers.get('Access-Control-Allow-Credentials'), 'true');
  for (const plan of ['pro', 'max']) {
    const order = await worker.fetch(new Request(api + '/api/create-order', {
      method: 'POST', headers, body: JSON.stringify({ plan, email: 'buyer@example.test' })
    }), env);
    assert.equal(order.status, 409);
  }
  assert.equal(db.sqlite.prepare('SELECT COUNT(*) AS n FROM payment_orders').get().n, 0);
  t.mock.timers.setTime(Date.parse('2026-12-31T16:00:00Z'));
  assert.deepEqual(await prices(), normal);
  t.mock.timers.setTime(Date.parse('2027-12-25T00:00:00Z'));
  assert.deepEqual(await prices(), normal);
});

function mockChristmasVerification(env, messages = []) {
  Object.assign(env, { MAIL_API_KEY: 'test', TURNSTILE_SECRET_KEY: 'test', OTP_PEPPER: 'x'.repeat(40) });
  let code;
  globalThis.fetch = async (url, init) => {
    if (url === 'https://challenges.cloudflare.com/turnstile/v0/siteverify') {
      const { response: token, secret } = JSON.parse(init.body);
      assert.equal(secret, 'test');
      if (token === 'expired' || token === 'bad-key') return Response.json({
        success: false, 'error-codes': [token === 'expired' ? 'timeout-or-duplicate' : 'invalid-input-secret']
      });
      if (token === 'other-host') return Response.json({success:true, hostname:'other.example', action:'christmas_pro'});
      return Response.json({ success: token !== 'invalid', hostname: new URL(env.ALLOWED_ORIGIN).hostname, action: 'christmas_' + token });
    }
    assert.equal(url, 'https://api.resend.com/emails');
    const message = JSON.parse(init.body);
    if (message.subject.startsWith('Verify')) code = message.text.match(/code is (\d{6})/)[1];
    else messages.push({ url, key: init.headers['Idempotency-Key'], ...message });
    return Response.json({ id: 'test-message' });
  };
  return async (request, inspect) => {
    const { plan } = await request.json();
    const post = fields => worker.fetch(new Request(request.url, {
      method: 'POST', headers: request.headers, body: JSON.stringify({ plan, ...fields })
    }), env);
    const start = await post({ token: plan });
    if (!start.ok) return start;
    const { challenge } = await start.json();
    assert.ok(challenge && code);
    const proof = { challenge, code };
    if (inspect) return inspect(post, proof);
    return post(proof);
  };
}

test('Free login survives a missing Christmas migration and activation succeeds once 0009 is applied', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-25T00:00:00Z') });
  const db = createD1FromMigrations();
  const origin = 'https://testerscan.me';
  const env = { DB: db, ALLOWED_ORIGIN: origin, CHRISTMAS_OFFER: 'enabled' };
  const token = 'f'.repeat(48);
  const headers = { Origin: origin, Cookie: '__Host-testerscan_session=' + token, 'Content-Type': 'application/json' };
  await seedSignedInUser(db, { id: 'free', email: 'free@example.test', displayName: 'Free', rawToken: token });
  const session = async () => (await (await worker.fetch(new Request('https://api.testerscan.me/api/auth/session', { headers }), env)).json()).user;
  const verify = mockChristmasVerification(env);
  const activate = () => verify(new Request('https://api.testerscan.me/api/billing/christmas', {
    method: 'POST', headers, body: JSON.stringify({ plan: 'max' })
  }));
  db.sqlite.exec('DROP TABLE christmas_passes');
  assert.equal((await session()).plan, 'free');
  const log = t.mock.method(console, 'error', () => {});
  assert.equal((await activate()).status, 503);
  assert.equal(log.mock.callCount(), 1);
  assert.equal((await session()).plan, 'free');
  db.sqlite.exec(fs.readFileSync(path.resolve(__dirname, '../migrations/0009_christmas_passes.sql'), 'utf8'));
  t.mock.timers.tick(61000);
  assert.equal((await activate()).status, 200);
  assert.equal((await session()).plan, 'max');
  assert.equal(db.sqlite.prepare('SELECT COUNT(*) AS n FROM payment_orders').get().n, 0);
});

test('Christmas pass requires sign-in and grants Pro or Max once without creating a payment', async (t) => {
  const start = Date.parse('2026-12-16T12:00:00Z');
  t.mock.timers.enable({ apis: ['Date'], now: start });
  const db = createD1FromMigrations();
  const origin = 'http://127.0.0.1:5178';
  const env = { DB: db, ALLOWED_ORIGIN: origin, CHRISTMAS_OFFER: 'enabled', MAIL_API_KEY: 'test-only' };
  const messages = [];
  const verify = mockChristmasVerification(env, messages);
  const first = 'a'.repeat(48);
  const second = 'b'.repeat(48);
  for (const token of [first, second]) {
    const id = token[0];
    await seedSignedInUser(db, { id, email: id + '@example.test', displayName: id, rawToken: token });
  }
  await db.prepare("UPDATE auth_sessions SET expires_at = '2027-02-01T00:00:00Z'").run();
  function request(token, plan, extraHeaders = {}) {
    return new Request(origin + (plan ? '/api/billing/christmas' : '/api/auth/session'), {
      headers: { Origin: origin, 'Content-Type': 'application/json', Cookie: 'testerscan_session=' + token, ...extraHeaders },
      method: plan ? 'POST' : 'GET',
      body: plan ? JSON.stringify({ plan }) : undefined
    });
  }
  const session = async token => (await (await worker.fetch(request(token), env)).json()).user;
  const claim = (token, plan) => verify(request(token, plan));
  const allowed = async (token, requiredPlan) =>
    (await verifyPaidAccess(request(token), env, { requiredPlan })).allowed;
  assert.equal((await session(first)).plan, 'free');
  assert.equal(await allowed(first, 'pro'), false);
  assert.equal((await claim('', 'max')).status, 401);
  assert.equal((await claim(first, 'admin')).status, 400);
  assert.equal((await worker.fetch(request(first, 'pro', { 'Sec-Fetch-Site': 'cross-site' }), env)).status, 403);
  assert.equal((await worker.fetch(request(first, 'max'), { ...env, CHRISTMAS_OFFER: '' })).status, 404);
  assert.equal(messages.length, 0);

  assert.equal((await worker.fetch(request(first, 'pro'), env)).status, 403);
  await verify(request(first, 'pro'), async (post, proof) => {
    for (const [token, reason] of [['expired', 'CF-EXPIRED'], ['invalid', 'CF-TOKEN'], ['other-host', 'CF-HOST'], ['max', 'CF-PLAN'], ['bad-key', 'CF-KEY']]) {
      const denied = await post({ token });
      assert.equal(denied.status, token === 'bad-key' ? 503 : 403);
      assert.match((await denied.json()).error, new RegExp(reason));
    }
    const resumed = await (await post({ token: 'pro' })).json();
    assert.equal(resumed.challenge, proof.challenge);
    assert.equal(resumed.reused, true);
    assert.equal(resumed.retryAfter, 60);
    assert.equal((await post({ ...proof, plan: 'max' })).status, 410);
    assert.equal((await post({ ...proof, code: proof.code === '000000' ? '111111' : '000000' })).status, 400);
    assert.equal((await session(first)).plan, 'free');
    const results = await Promise.all([post(proof), post(proof)]);
    assert.deepEqual(results.map(r => r.status).sort(), [200, 410]);
  });
  assert.equal((await session(first)).plan, 'pro');
  assert.equal((await (await worker.fetch(request(first), { ...env, CHRISTMAS_OFFER: '' })).json()).user.plan, 'pro');
  assert.equal(await allowed(first, 'pro'), true);
  assert.equal(await allowed(first, 'max'), false);
  assert.equal((await session(second)).plan, 'free');
  assert.equal(await allowed(second, 'max'), false);
  assert.equal((await claim(second, 'max')).status, 200);
  assert.equal(await allowed(second, 'max'), true);
  t.mock.timers.tick(3600000);
  assert.equal((await claim(first, 'max')).status, 200);
  await verify(request(first, 'pro'), async (post, proof) => {
    t.mock.timers.tick(300000);
    assert.equal((await post(proof)).status, 410);
  });
  const upgraded = await session(first);
  assert.equal(upgraded.plan, 'max');
  assert.equal(upgraded.planExpiresAt, '2027-01-15T12:00:00.000Z');
  assert.deepEqual(messages.map(m => [m.to[0], m.subject]), [
    ['a@example.test', 'Your TesterScan Pro Christmas pass is active'],
    ['b@example.test', 'Your TesterScan Max Christmas pass is active'],
    ['a@example.test', 'Your TesterScan Max Christmas pass is active']
  ]);
  assert.equal(new Set(messages.map(m => m.key)).size, 3);
  for (const m of messages) {
    assert.equal(m.url, 'https://api.resend.com/emails');
    assert.match(m.text, /100% Christmas discount.*₱0.*2027.*Philippine time/);
    assert.match(m.html, /₱0/);
  }
  assert.equal(await allowed(first, 'pro'), true);
  assert.equal(await allowed(first, 'max'), true);
  assert.equal(db.sqlite.prepare('SELECT COUNT(*) AS n FROM payment_orders').get().n, 0);
  assert.equal(db.sqlite.prepare('SELECT COUNT(*) AS n FROM christmas_passes').get().n, 2);
  await db.prepare("UPDATE users SET plan='pro', plan_expires_at='2099-01-01 00:00:00' WHERE id='b'").run();
  t.mock.timers.setTime(Date.parse('2026-12-31T16:00:00Z'));
  assert.equal((await claim(first, 'max')).status, 404);
  assert.equal((await session(first)).plan, 'max');
  t.mock.timers.setTime(Date.parse(upgraded.planExpiresAt));
  assert.equal((await session(first)).plan, 'free');
  assert.equal(await allowed(first, 'max'), false);
  assert.equal((await session(second)).plan, 'pro');
  assert.equal(await allowed(second, 'pro'), true);
  assert.equal(await allowed(second, 'max'), false);
});

test('Christmas access on HTTPS follows the account across sessions without replacing a paid subscription', async (t) => {
  t.mock.timers.enable({ apis: ['Date'], now: Date.parse('2026-12-26T05:00:00Z') });
  const db = createD1FromMigrations();
  const origin = 'https://testerscan.me';
  const env = { DB: db, ALLOWED_ORIGIN: origin, CHRISTMAS_OFFER: 'enabled' };
  const token = 'a'.repeat(48);
  const renewed = 'b'.repeat(48);
  await seedSignedInUser(db, { id: 'paid', email: 'paid@example.test', displayName: 'Paid', rawToken: token });
  await db.prepare("UPDATE users SET plan = 'max', plan_expires_at = '2099-01-01 00:00:00' WHERE id = 'paid'").run();
  const verify = mockChristmasVerification(env);
  function send(cookie, plan) {
    const req = new Request('https://api.testerscan.me' + (plan ? '/api/billing/christmas' : '/api/auth/session'), {
      headers: { Origin: origin, 'Content-Type': 'application/json', 'Sec-Fetch-Site': 'same-site', Cookie: '__Host-testerscan_session=' + cookie },
      method: plan ? 'POST' : 'GET', body: plan ? JSON.stringify({ plan }) : undefined
    });
    return plan ? verify(req) : worker.fetch(req, env);
  }
  const { user } = await (await send(token, 'pro')).json();
  assert.equal(user.plan, 'max');
  assert.equal(user.planExpiresAt, '2099-01-01 00:00:00');
  assert.equal(user.christmasExpiresAt, '2027-01-25T05:00:00.000Z');
  await db.prepare("UPDATE auth_sessions SET revoked_at = ? WHERE user_id = 'paid'").bind(new Date().toISOString()).run();
  assert.equal((await send(token, 'max')).status, 401);
  await db.prepare("INSERT INTO auth_sessions (token_hash, user_id, expires_at) VALUES (?, 'paid', '2027-02-01T00:00:00Z')")
    .bind(await sha256HexTest(renewed)).run();
  assert.equal((await (await send(renewed)).json()).user.christmasExpiresAt, user.christmasExpiresAt);
  assert.equal((await (await send(renewed, 'max')).json()).user.planExpiresAt, user.planExpiresAt);
  assert.equal(db.sqlite.prepare('SELECT COUNT(*) AS n FROM payment_orders').get().n, 0);
});

test('per-user assessments are strictly isolated in D1 and track domains_scanned_count per account', async () => {
  const db = createD1FromMigrations();
  const env = {
    ALLOWED_ORIGIN: 'https://testerscan.me',
    DB: db,
    SCAN_LIMITS: createKv()
  };

  const user1Token = 'user1_session_token_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
  const user2Token = 'user2_session_token_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb';
  await seedSignedInUser(db, { id: 'usr_1', email: 'user1@gmail.com', displayName: 'User One', rawToken: user1Token });
  await seedSignedInUser(db, { id: 'usr_2', email: 'user2@gmail.com', displayName: 'User Two', rawToken: user2Token });

  globalThis.fetch = async (input) => {
    const parsed = new URL(typeof input === 'string' || input instanceof URL ? input : input.url);
    if (parsed.hostname === 'cloudflare-dns.com') {
      const type = parsed.searchParams.get('type');
      const answers = type === 'A' ? [{ type: 1, data: '93.184.216.34' }] : [];
      return new Response(JSON.stringify({ Status: 0, Answer: answers }), {
        status: 200,
        headers: { 'Content-Type': 'application/dns-json' }
      });
    }
    return new Response('<html><head><title>Example</title></head><body>ok</body></html>', {
      status: 200,
      headers: {
        'Content-Type': 'text/html',
        'Strict-Transport-Security': 'max-age=31536000; includeSubDomains'
      }
    });
  };

  // Unauthenticated GET /api/assessments must fail with 401
  const anonRes = await worker.fetch(new Request('https://api.testerscan.me/api/assessments', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me' }
  }), env, {});
  assert.equal(anonRes.status, 401);

  // User 1 assesses example.org
  const assessRes = await worker.fetch(new Request('https://api.testerscan.me/api/assess', {
    method: 'POST',
    headers: {
      Origin: 'https://testerscan.me',
      'Content-Type': 'application/json',
      Cookie: `__Host-testerscan_session=${user1Token}`,
      'cf-connecting-ip': '203.0.113.101'
    },
    body: JSON.stringify({ url: 'https://example.org', authorized: true })
  }), env, {});
  const assessData = await assessRes.json();
  assert.equal(assessRes.status, 200);
  assert.equal(assessData.success, true);
  assert.equal(assessData.savedToAccount, true);
  assert.equal(assessData.domainsScannedCount, 1);

  const reportId = assessData.assessment.id;

  // User 1 sees their own report and domainsScannedCount = 1
  const user1HistRes = await worker.fetch(new Request('https://api.testerscan.me/api/assessments', {
    method: 'GET',
    headers: {
      Origin: 'https://testerscan.me',
      Cookie: `__Host-testerscan_session=${user1Token}`
    }
  }), env, {});
  const user1Hist = await user1HistRes.json();
  assert.equal(user1HistRes.status, 200);
  assert.equal(user1Hist.assessments.length, 1);
  assert.equal(user1Hist.assessments[0].id, reportId);
  assert.equal(user1Hist.assessments[0].host, 'example.org');
  assert.equal(user1Hist.domainsScannedCount, 1);

  const user1SessionRes = await worker.fetch(new Request('https://api.testerscan.me/api/auth/session', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me', Cookie: `__Host-testerscan_session=${user1Token}` }
  }), env, {});
  const user1Session = await user1SessionRes.json();
  assert.equal(user1Session.user.domainsScannedCount, 1);

  // User 2 sees completely blank history (0 assessments, 0 domainsScannedCount)
  const user2HistRes = await worker.fetch(new Request('https://api.testerscan.me/api/assessments', {
    method: 'GET',
    headers: {
      Origin: 'https://testerscan.me',
      Cookie: `__Host-testerscan_session=${user2Token}`
    }
  }), env, {});
  const user2Hist = await user2HistRes.json();
  assert.equal(user2HistRes.status, 200);
  assert.deepEqual(user2Hist.assessments, []);
  assert.equal(user2Hist.domainsScannedCount, 0);

  const user2SessionRes = await worker.fetch(new Request('https://api.testerscan.me/api/auth/session', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me', Cookie: `__Host-testerscan_session=${user2Token}` }
  }), env, {});
  const user2Session = await user2SessionRes.json();
  assert.equal(user2Session.user.domainsScannedCount, 0);

  // User 2 cannot update or clear User 1's report
  const crossUpdateRes = await worker.fetch(new Request('https://api.testerscan.me/api/assessments/update', {
    method: 'POST',
    headers: {
      Origin: 'https://testerscan.me',
      'Content-Type': 'application/json',
      Cookie: `__Host-testerscan_session=${user2Token}`
    },
    body: JSON.stringify({ assessment: { ...assessData.assessment, risk: 'Tampered' } })
  }), env, {});
  assert.equal(crossUpdateRes.status, 404);

  const user2ClearRes = await worker.fetch(new Request('https://api.testerscan.me/api/assessments/clear', {
    method: 'POST',
    headers: {
      Origin: 'https://testerscan.me',
      'Content-Type': 'application/json',
      Cookie: `__Host-testerscan_session=${user2Token}`
    },
    body: '{}'
  }), env, {});
  assert.equal(user2ClearRes.status, 200);

  // User 1's report must still exist intact and User 1 can update it
  const ownUpdateRes = await worker.fetch(new Request('https://api.testerscan.me/api/assessments/update', {
    method: 'POST',
    headers: {
      Origin: 'https://testerscan.me',
      'Content-Type': 'application/json',
      Cookie: `__Host-testerscan_session=${user1Token}`
    },
    body: JSON.stringify({ assessment: { ...assessData.assessment, secretScan: { summary: { jsFilesInspected: 2 } } } })
  }), env, {});
  assert.equal(ownUpdateRes.status, 200);

  const user1AfterRes = await worker.fetch(new Request('https://api.testerscan.me/api/assessments', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me', Cookie: `__Host-testerscan_session=${user1Token}` }
  }), env, {});
  const user1After = await user1AfterRes.json();
  assert.equal(user1After.assessments.length, 1);
  assert.equal(user1After.assessments[0].secretScan.summary.jsFilesInspected, 2);

  // User 1 clears their history; rows are deleted while lifetime domains_scanned_count stays tracked in D1
  const user1ClearRes = await worker.fetch(new Request('https://api.testerscan.me/api/assessments/clear', {
    method: 'POST',
    headers: {
      Origin: 'https://testerscan.me',
      'Content-Type': 'application/json',
      Cookie: `__Host-testerscan_session=${user1Token}`
    },
    body: '{}'
  }), env, {});
  assert.equal(user1ClearRes.status, 200);

  const user1ClearedHist = await (await worker.fetch(new Request('https://api.testerscan.me/api/assessments', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me', Cookie: `__Host-testerscan_session=${user1Token}` }
  }), env, {})).json();
  assert.deepEqual(user1ClearedHist.assessments, []);
  assert.equal(user1ClearedHist.domainsScannedCount, 1);

  // Verify database column directly
  const dbRow = await db.prepare('SELECT domains_scanned_count FROM users WHERE id = ?').bind('usr_1').first();
  assert.equal(dbRow.domains_scanned_count, 1);
});

async function hmacSha256HexTest(secret, body) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(body));
  return Array.from(new Uint8Array(sig), (b) => b.toString(16).padStart(2, '0')).join('');
}

test('underpayment claims (₱30 Pro / ₱200 Max) return 400 without banning, reject duplicate refs, enforce webhook 401/HMAC, and expose admin unclaimed view', async () => {
  const db = createD1FromMigrations();
  const env = {
    ALLOWED_ORIGIN: 'https://testerscan.me',
    ADMIN_EMAIL: 'admin@gmail.com',
    DB: db,
    SCAN_LIMITS: createKv(),
    WEBHOOK_SECRET: 'strict-webhook-secret-999'
  };

  const buyerToken = 'buyer_session_token_ccccccccccccccccccccccccccccccc';
  const adminToken = 'admin_session_token_ddddddddddddddddddddddddddddddd';
  await seedSignedInUser(db, { id: 'usr_buyer', email: 'buyer@gmail.com', displayName: 'Buyer', rawToken: buyerToken });
  await seedSignedInUser(db, { id: 'usr_admin', email: 'admin@gmail.com', displayName: 'Admin', rawToken: adminToken });

  // 1. Webhook rejects missing or invalid secret/signature with 401
  const noSecretRes = await worker.fetch(new Request('https://api.testerscan.me/api/sms-webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sender: 'GCash', message: 'You have received PHP 58.50. Ref. No. NOAUTH01.' })
  }), env, {});
  assert.equal(noSecretRes.status, 401);

  const badSigRes = await worker.fetch(new Request('https://api.testerscan.me/api/sms-webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Signature': 'sha256=' + '0'.repeat(64) },
    body: JSON.stringify({ sender: 'GCash', message: 'You have received PHP 58.50. Ref. No. BADSIG01.' })
  }), env, {});
  assert.equal(badSigRes.status, 401);

  // 2. Valid HMAC X-Webhook-Signature records underpayments (₱30 and ₱200) in unclaimed_payments without unlocking
  for (const [amount, ref] of [['30.00', 'UNDERPRO30'], ['200.00', 'UNDERMAX200']]) {
    const rawBody = JSON.stringify({ sender: 'GCash', message: `You have received PHP ${amount} of GCash. Ref. No. ${ref}.` });
    const sig = await hmacSha256HexTest(env.WEBHOOK_SECRET, rawBody);
    const res = await worker.fetch(new Request('https://api.testerscan.me/api/sms-webhook', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Webhook-Signature': `sha256=${sig}` },
      body: rawBody
    }), env, {});
    const data = await res.json();
    assert.equal(res.status, 200);
    assert.equal(data.unclaimed, true);
  }

  // 3. Buyer tries claiming ₱30 for Pro (₱58) and ₱200 for Max (₱290) -> 400, stays on Free, NOT banned
  const proOrder = await (await worker.fetch(new Request('https://api.testerscan.me/api/create-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', Cookie: `__Host-testerscan_session=${buyerToken}` },
    body: JSON.stringify({ email: 'buyer@gmail.com', plan: 'pro' })
  }), env, {})).json();

  const underProRes = await worker.fetch(new Request('https://api.testerscan.me/api/claim-reference', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', Cookie: `__Host-testerscan_session=${buyerToken}` },
    body: JSON.stringify({ orderId: proOrder.orderId, orderToken: proOrder.orderToken, referenceNo: 'UNDERPRO30' })
  }), env, {});
  const underProData = await underProRes.json();
  assert.equal(underProRes.status, 400);
  assert.match(underProData.error, /₱30\.00.*below.*₱58\.00.*support/i);

  const maxOrder = await (await worker.fetch(new Request('https://api.testerscan.me/api/create-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', Cookie: `__Host-testerscan_session=${buyerToken}` },
    body: JSON.stringify({ email: 'buyer@gmail.com', plan: 'max' })
  }), env, {})).json();

  const underMaxRes = await worker.fetch(new Request('https://api.testerscan.me/api/claim-reference', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', Cookie: `__Host-testerscan_session=${buyerToken}` },
    body: JSON.stringify({ orderId: maxOrder.orderId, orderToken: maxOrder.orderToken, referenceNo: 'UNDERMAX200' })
  }), env, {});
  const underMaxData = await underMaxRes.json();
  assert.equal(underMaxRes.status, 400);
  assert.match(underMaxData.error, /₱200\.00.*below.*₱290\.00.*support/i);

  // User stays on Free and is NOT banned (session still active)
  const sessionAfterUnderpay = await (await worker.fetch(new Request('https://api.testerscan.me/api/auth/session', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me', Cookie: `__Host-testerscan_session=${buyerToken}` }
  }), env, {})).json();
  assert.equal(sessionAfterUnderpay.authenticated, true);
  assert.equal(sessionAfterUnderpay.user.plan, 'free');

  // 4. Admin-only unclaimed payments endpoint (401 anon, 403 non-admin, 200 admin)
  const anonAdminRes = await worker.fetch(new Request('https://api.testerscan.me/api/admin/unclaimed-payments', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me' }
  }), env, {});
  assert.equal(anonAdminRes.status, 401);

  const buyerAdminRes = await worker.fetch(new Request('https://api.testerscan.me/api/admin/unclaimed-payments', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me', Cookie: `__Host-testerscan_session=${buyerToken}` }
  }), env, {});
  assert.equal(buyerAdminRes.status, 403);

  const adminListRes = await worker.fetch(new Request('https://api.testerscan.me/api/admin/unclaimed-payments', {
    method: 'GET',
    headers: { Origin: 'https://testerscan.me', Cookie: `__Host-testerscan_session=${adminToken}` }
  }), env, {});
  const adminList = await adminListRes.json();
  assert.equal(adminListRes.status, 200);
  assert.equal(adminList.unclaimedPayments.length, 2);

  // 5. Valid claim succeeds, and duplicate reference reuse on another order is rejected with 409
  await worker.fetch(new Request('https://api.testerscan.me/api/sms-webhook', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Webhook-Secret': env.WEBHOOK_SECRET },
    body: JSON.stringify({ sender: 'Maya', message: 'You received PHP 58.00 via QR Ph. Ref. No. VALIDPRO58.' })
  }), env, {});

  const claimOk = await worker.fetch(new Request('https://api.testerscan.me/api/claim-reference', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', Cookie: `__Host-testerscan_session=${buyerToken}` },
    body: JSON.stringify({ orderId: proOrder.orderId, orderToken: proOrder.orderToken, referenceNo: 'VALIDPRO58' })
  }), env, {});
  assert.equal(claimOk.status, 200);

  const dupClaim = await worker.fetch(new Request('https://api.testerscan.me/api/claim-reference', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', Cookie: `__Host-testerscan_session=${buyerToken}` },
    body: JSON.stringify({ orderId: maxOrder.orderId, orderToken: maxOrder.orderToken, referenceNo: 'VALIDPRO58' })
  }), env, {});
  assert.equal(dupClaim.status, 409);

  // 6. Stale pending orders (>30 minutes) auto-expire cleanly so centavo slots recycle
  await db.prepare(`
    INSERT INTO payment_orders (user_email, plan, exact_amount, status, created_at)
    VALUES ('stale@gmail.com', 'pro', 58.77, 'pending', datetime('now', '-45 minutes'))
  `).run();
  await worker.fetch(new Request('https://api.testerscan.me/api/create-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ email: 'fresh@gmail.com', plan: 'pro' })
  }), env, {});
  const staleRow = await db.prepare(`SELECT status FROM payment_orders WHERE user_email = 'stale@gmail.com'`).first();
  assert.equal(staleRow.status, 'expired');
});

test('first sign-in sends branded Welcome email once via Resend and does not duplicate on subsequent sign-ins', async () => {
  const db = createD1FromMigrations();
  const sentEmails = [];
  globalThis.fetch = async (input, options = {}) => {
    if (String(input) === 'https://api.resend.com/emails') {
      sentEmails.push(JSON.parse(options.body));
      return new Response(JSON.stringify({ id: `email_${sentEmails.length}` }), { status: 200 });
    }
    throw new Error(`Unexpected outbound fetch: ${input}`);
  };

  const env = {
    ALLOWED_ORIGIN: 'https://testerscan.me',
    MAIL_FROM: 'TesterScan <noreply@testerscan.me>',
    MAIL_API_KEY: 're_test_welcome_key',
    OTP_PEPPER: 'a'.repeat(40),
    DB: db,
    SCAN_LIMITS: createKv()
  };

  const pendingPromises = [];
  const ctx = { waitUntil: (p) => pendingPromises.push(p) };

  // Request OTP code
  const reqOtp = await worker.fetch(new Request('https://api.testerscan.me/api/auth/email/request-code', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', 'cf-connecting-ip': '203.0.113.200' },
    body: JSON.stringify({ email: 'newtester@gmail.com' })
  }), env, ctx);
  const otpMeta = await reqOtp.json();
  assert.equal(reqOtp.status, 200);
  assert.equal(sentEmails.length, 1);
  const codeMatch = /\b(\d{6})\b/.exec(sentEmails[0].text);
  assert.ok(codeMatch);

  // Verify OTP (1st sign-in) -> triggers Welcome email once
  const verifyRes = await worker.fetch(new Request('https://api.testerscan.me/api/auth/email/verify-code', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', 'cf-connecting-ip': '203.0.113.200' },
    body: JSON.stringify({ email: 'newtester@gmail.com', challengeId: otpMeta.challengeId, code: codeMatch[1] })
  }), env, ctx);
  assert.equal(verifyRes.status, 200);
  await Promise.all(pendingPromises);

  assert.equal(sentEmails.length, 2);
  assert.equal(sentEmails[1].subject, 'Welcome to TesterScan — Your workspace is ready');
  assert.match(sentEmails[1].html, /testerscan-email-logo\.png/);
  assert.match(sentEmails[1].html, /Welcome to TesterScan/);

  // 2nd sign-in must NOT send a duplicate Welcome email
  await db.prepare('DELETE FROM sign_in_challenges').run();
  const reqOtp2 = await worker.fetch(new Request('https://api.testerscan.me/api/auth/email/request-code', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', 'cf-connecting-ip': '203.0.113.201' },
    body: JSON.stringify({ email: 'newtester@gmail.com' })
  }), env, ctx);
  const otpMeta2 = await reqOtp2.json();
  const codeMatch2 = /\b(\d{6})\b/.exec(sentEmails[2].text);

  pendingPromises.length = 0;
  const verifyRes2 = await worker.fetch(new Request('https://api.testerscan.me/api/auth/email/verify-code', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json', 'cf-connecting-ip': '203.0.113.201' },
    body: JSON.stringify({ email: 'newtester@gmail.com', challengeId: otpMeta2.challengeId, code: codeMatch2[1] })
  }), env, ctx);
  assert.equal(verifyRes2.status, 200);
  await Promise.all(pendingPromises);
  assert.equal(sentEmails.length, 3, 'Should not send a second Welcome email on repeat sign-in');
});
