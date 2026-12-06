import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import worker from './index.js';

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

function dnsAnswers(host, type) {
  const records = {
    'example.org': {
      A: ['93.184.216.34'],
      AAAA: [],
      NS: ['ns1.example.org.'],
      MX: ['10 mail.example.org.'],
      CAA: ['0 issue "letsencrypt.org"']
    },
    'www.example.org': {
      A: ['93.184.216.34'],
      AAAA: [],
      NS: ['ns1.example.org.'],
      MX: ['10 mail.example.org.'],
      CAA: ['0 issue "letsencrypt.org"']
    },
    'private.example.org': {
      A: ['10.20.30.40'],
      AAAA: [],
      NS: [], MX: [], CAA: []
    }
  };
  const data = records[host]?.[type] || [];
  const types = { A: 1, NS: 2, MX: 15, AAAA: 28, CAA: 257 };
  return data.map((value) => ({ type: types[type], data: value }));
}

function mockFetch({ externalRedirect = false } = {}) {
  const requests = [];
  globalThis.fetch = async (input, options = {}) => {
    const url = new URL(input);
    requests.push({ url, options });
    if (url.hostname === 'cloudflare-dns.com') {
      const answer = dnsAnswers(url.searchParams.get('name'), url.searchParams.get('type'));
      return new Response(JSON.stringify({ Status: 0, Answer: answer }), {
        status: 200,
        headers: { 'Content-Type': 'application/dns-json' }
      });
    }

    if (url.hostname === 'example.org') {
      if (options.method === 'HEAD' && url.protocol === 'http:') {
        return new Response(null, { status: 301, headers: { Location: externalRedirect ? 'https://outside.test/' : 'https://www.example.org/' } });
      }
      if (options.method === 'HEAD' && url.protocol === 'https:') {
        return new Response(null, { status: 301, headers: { Location: 'https://www.example.org/' } });
      }
      return new Response(null, { status: 200 });
    }

    if (url.hostname === 'www.example.org') {
      return new Response(null, {
        status: 200,
        headers: {
          'Strict-Transport-Security': 'max-age=31536000; includeSubDomains',
          'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'",
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'strict-origin-when-cross-origin'
        }
      });
    }

    throw new Error(`Unexpected outbound request to ${url.hostname}`);
  };
  return requests;
}

function createKv() {
  const values = new Map();
  return {
    async get(key) { return values.get(key) || null; },
    async put(key, value) { values.set(key, value); },
    async delete(key) { values.delete(key); }
  };
}

async function postAssessment({ url = 'https://example.org/', authorized = true, ip = '203.0.113.42', kv = createKv() } = {}) {
  const request = new Request('https://worker.test/api/assess', {
    method: 'POST',
    headers: {
      Origin: 'https://testerscan.me',
      'Content-Type': 'application/json',
      'cf-connecting-ip': ip
    },
    body: JSON.stringify({ url, authorized })
  });
  return worker.fetch(request, { ALLOWED_ORIGIN: 'https://testerscan.me', SCAN_LIMITS: kv }, {});
}

test('returns observed HTTPS, redirect, headers, and DNS data for an authorized domain', async () => {
  const requests = mockFetch();
  const response = await postAssessment();
  const payload = await response.json();

  assert.equal(response.status, 200);
  assert.equal(payload.success, true);
  assert.equal(payload.assessment.host, 'example.org');
  assert.equal(payload.assessment.tls.status, 'verified');
  assert.equal(payload.assessment.http.httpsAvailable, true);
  assert.equal(payload.assessment.http.httpRedirectsToHttps, true);
  assert.equal(payload.assessment.http.headers.find((header) => header.name === 'strict-transport-security').value, 'max-age=31536000; includeSubDomains');
  assert.deepEqual(payload.assessment.dns.a, ['93.184.216.34']);
  assert.deepEqual(payload.assessment.dns.caa, ['0 issue "letsencrypt.org"']);
  assert.equal(requests.some(({ url }) => url.hostname === 'outside.test'), false);
});

test('requires authorization and rejects IP literals before making outbound requests', async () => {
  const requests = mockFetch();
  const unauthorized = await postAssessment({ authorized: false });
  const unauthorizedBody = await unauthorized.json();
  assert.equal(unauthorized.status, 400);
  assert.match(unauthorizedBody.error, /authorized to assess/i);

  const before = requests.length;
  const ipTarget = await postAssessment({ url: 'http://127.0.0.1/', ip: '203.0.113.43' });
  assert.equal(ipTarget.status, 400);
  assert.equal(requests.length, before);
});

test('blocks a domain that resolves to a private address', async () => {
  const requests = [];
  globalThis.fetch = async (input) => {
    const url = new URL(input);
    requests.push(url);
    const type = url.searchParams.get('type');
    const answer = dnsAnswers('private.example.org', type);
    return new Response(JSON.stringify({ Status: 0, Answer: answer }), {
      status: 200,
      headers: { 'Content-Type': 'application/dns-json' }
    });
  };

  const response = await postAssessment({ url: 'private.example.org', ip: '203.0.113.44' });
  const payload = await response.json();
  assert.equal(response.status, 422);
  assert.match(payload.error, /non-public address/i);
  assert.equal(requests.every((url) => url.hostname === 'cloudflare-dns.com'), true);
});

test('fails closed when the rate-limit KV binding is missing', async () => {
  mockFetch();
  const response = await postAssessment({ kv: null, ip: '203.0.113.47' });
  const payload = await response.json();
  assert.equal(response.status, 503);
  assert.match(payload.error, /not configured/i);
});

test('does not follow an HTTP redirect to a different host', async () => {
  const requests = mockFetch({ externalRedirect: true });
  const response = await postAssessment({ ip: '203.0.113.45' });
  const payload = await response.json();

  assert.equal(response.status, 200);
  assert.equal(payload.assessment.http.httpRedirectsToHttps, false);
  assert.equal(payload.assessment.http.httpRedirects[0].destination, 'External redirect not followed');
  assert.equal(requests.some(({ url }) => url.hostname === 'outside.test'), false);
});

test('rate limits the assessment route after five requests for an IP', async () => {
  mockFetch();
  const kv = createKv();
  for (let index = 0; index < 5; index += 1) {
    const response = await postAssessment({ ip: '203.0.113.46', kv });
    assert.equal(response.status, 200);
  }

  const limited = await postAssessment({ ip: '203.0.113.46', kv });
  const payload = await limited.json();
  assert.equal(limited.status, 429);
  assert.match(payload.error, /15 minutes/i);
});
