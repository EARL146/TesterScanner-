import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { checkRateLimit, hasRateLimitStore } from './redisRateLimit.js';

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function createKv() {
  const values = new Map();
  return {
    values,
    async get(key) { return values.get(key) || null; },
    async put(key, value, options) {
      values.set(key, value);
      assert.equal(options?.expirationTtl, 900);
    }
  };
}

const redisEnv = {
  UPSTASH_REDIS_REST_URL: 'https://test-redis.upstash.io',
  UPSTASH_REDIS_REST_TOKEN: 'test-only-redis-token'
};

test('uses Upstash Redis EVAL to atomically check multiple rate-limit keys', async () => {
  let requestBody;
  globalThis.fetch = async (url, options) => {
    assert.equal(url, redisEnv.UPSTASH_REDIS_REST_URL + '/');
    assert.equal(options.method, 'POST');
    assert.equal(options.headers.Authorization, `Bearer ${redisEnv.UPSTASH_REDIS_REST_TOKEN}`);
    requestBody = JSON.parse(options.body);
    return new Response(JSON.stringify({ result: [1] }), { status: 200 });
  };

  assert.equal(await checkRateLimit(redisEnv, ['login-ip:203.0.113.5', 'login-email:hash'], 5, 900), true);
  assert.equal(requestBody[0], 'EVAL');
  assert.equal(requestBody[2], '2');
  assert.equal(requestBody[3], 'testerscan:rate-limit:login-ip:203.0.113.5');
  assert.equal(requestBody[4], 'testerscan:rate-limit:login-email:hash');
  assert.equal(requestBody.at(-2), '5');
  assert.equal(requestBody.at(-1), '900');
  assert.match(requestBody[1], /redis\.call\('INCR'/);
});

test('rejects a Redis counter that reached its limit', async () => {
  globalThis.fetch = async () => new Response(JSON.stringify({ result: [0, 5] }), { status: 200 });
  assert.equal(await checkRateLimit(redisEnv, 'login-ip:203.0.113.5', 5, 900), false);
});

test('falls back to Cloudflare KV if Redis cannot be reached', async () => {
  globalThis.fetch = async () => { throw new Error('simulated Redis outage'); };
  const kv = createKv();
  assert.equal(await checkRateLimit({ ...redisEnv, SCAN_LIMITS: kv }, 'assessment:203.0.113.5', 5, 900), true);
  assert.equal(kv.values.get('assessment:203.0.113.5'), '1');
});

test('fails closed when configured Redis is unavailable and no KV fallback exists', async () => {
  globalThis.fetch = async () => { throw new Error('simulated Redis outage'); };
  assert.equal(await checkRateLimit(redisEnv, 'auth:203.0.113.5', 5, 900), false);
  assert.equal(hasRateLimitStore(redisEnv), true);
});

test('returns an unconfigured result when neither Redis nor KV is available', async () => {
  assert.equal(await checkRateLimit({}, 'assessment:203.0.113.5', 5, 900), null);
  assert.equal(hasRateLimitStore({}), false);
});
