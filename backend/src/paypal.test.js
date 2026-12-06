import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import worker from './index.js';

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

const baseEnv = {
  ALLOWED_ORIGIN: 'https://testerscan.me',
  PAYPAL_MODE: 'sandbox',
  PAYPAL_CLIENT_ID: 'test-client-id-123',
  PAYPAL_CLIENT_SECRET: 'test-secret-456',
  PAYPAL_PRO_PRICE_USD: '5.00'
};

test('returns public PayPal config with security headers and without exposing credentials', async () => {
  const req = new Request('https://worker.test/api/paypal/config', {
    method: 'GET',
    headers: { Origin: 'https://www.testerscan.me' }
  });
  const res = await worker.fetch(req, baseEnv, {});
  const body = await res.json();

  assert.equal(res.status, 200);
  assert.equal(res.headers.get('X-Content-Type-Options'), 'nosniff');
  assert.equal(res.headers.get('X-Frame-Options'), 'DENY');
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), 'https://www.testerscan.me');
  assert.equal(body.enabled, true);
  assert.equal(body.clientSecret, undefined);
  assert.equal(body.clientId, undefined);
  assert.equal(body.price, '5.00');
  assert.equal(body.currency, 'USD');
});

test('blocks localhost Origin against production Worker URL and enforces JSON Content-Type', async () => {
  const localOriginReq = new Request('https://worker.test/api/paypal/config', {
    method: 'GET',
    headers: { Origin: 'http://localhost:3000' }
  });
  const blockedRes = await worker.fetch(localOriginReq, baseEnv, {});
  assert.equal(blockedRes.status, 403);

  const badTypeReq = new Request('https://worker.test/api/paypal/create-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'text/plain' },
    body: '{"host":"example.org"}'
  });
  const badTypeRes = await worker.fetch(badTypeReq, baseEnv, {});
  assert.equal(badTypeRes.status, 415);
});

test('creates and captures a PayPal order end-to-end with HMAC signature and domain/amount checks', async () => {
  globalThis.fetch = async (input) => {
    const url = String(input);
    if (url.endsWith('/v1/oauth2/token')) {
      return new Response(JSON.stringify({ access_token: 'mock-oauth-token' }), { status: 200 });
    }
    if (url.endsWith('/v2/checkout/orders')) {
      return new Response(JSON.stringify({
        id: 'ORDER123456789',
        status: 'CREATED',
        links: [{ rel: 'approve', href: 'https://www.sandbox.paypal.com/checkoutnow?token=ORDER123456789' }]
      }), { status: 201 });
    }
    if (url.endsWith('/v2/checkout/orders/ORDER123456789/capture')) {
      return new Response(JSON.stringify({
        id: 'ORDER123456789',
        status: 'COMPLETED',
        purchase_units: [{
          custom_id: 'example.org',
          payments: {
            captures: [{
              amount: { currency_code: 'USD', value: '5.00' },
              create_time: '2026-12-06T06:00:00Z'
            }]
          }
        }]
      }), { status: 201 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };

  const createReq = new Request('https://worker.test/api/paypal/create-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({
      host: 'example.org',
      returnUrl: 'https://testerscan.me/?p=%2Freports%2F123&paypal_status=approved',
      cancelUrl: 'https://testerscan.me/?p=%2Freports%2F123&paypal_status=cancelled'
    })
  });
  const createRes = await worker.fetch(createReq, baseEnv, {});
  const createBody = await createRes.json();
  assert.equal(createRes.status, 200);
  assert.equal(createBody.orderId, 'ORDER123456789');
  assert.equal(createBody.approveUrl, 'https://www.sandbox.paypal.com/checkoutnow?token=ORDER123456789');

  const mismatchReq = new Request('https://worker.test/api/paypal/capture-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ orderId: 'ORDER123456789', host: 'other-domain.org' })
  });
  const mismatchRes = await worker.fetch(mismatchReq, baseEnv, {});
  assert.equal(mismatchRes.status, 403);

  const captureReq = new Request('https://worker.test/api/paypal/capture-order', {
    method: 'POST',
    headers: { Origin: 'https://testerscan.me', 'Content-Type': 'application/json' },
    body: JSON.stringify({ orderId: 'ORDER123456789', host: 'example.org' })
  });
  const captureRes = await worker.fetch(captureReq, baseEnv, {});
  const captureBody = await captureRes.json();
  assert.equal(captureRes.status, 200);
  assert.equal(captureBody.success, true);
  assert.equal(captureBody.status, 'COMPLETED');
  assert.equal(captureBody.host, 'example.org');
  assert.match(captureBody.signature, /^v1\.[a-f0-9]{64}$/);
});
