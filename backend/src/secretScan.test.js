import test, { afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { discoverApiEndpointsInText } from './apiDiscovery.js';
import { executeSecretScan, maskSecret, scanTextForSecrets, SECRET_SCAN_LIMITS } from './secretScanner.js';

const originalFetch = globalThis.fetch;

afterEach(() => {
  globalThis.fetch = originalFetch;
});

// Construct synthetic credentials dynamically so test fixtures never contain raw vendor literals.
function syntheticSecrets() {
  const b64u = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  const jwtSig = 'SyntheticSignatureForTestingOnlyQw8Er5Ty2Ui9Op4As7Df6Gh1Jk3Lm0Zx';
  return {
    openaiProj: 'sk-proj-' + 'R9wK2mQ7xN4cV8pL3dF6hJ1sB5uT0yZa',
    openaiLegacy: 'sk-' + 'M7cL2gK9y3R8vW4xZ6pQ5tT3BlbkFJQ8wE4rT6yU1iO3pA5sD7fG9hJ2kL4zX',
    anthropic: 'sk-ant-api03-' + 'Qw8Er5Ty2Ui9Op4As7Df6Gh1Jk3Lm0Zx',
    stripeLive: 'sk_live_' + 'Qw8Er5Ty2Ui9Op4As7Df6Gh1Jk3Lm0Zx',
    stripeTest: 'sk_test_' + 'V4bN7mK2pR9xT5cF1aS8dG3hJ6uY0zWq',
    stripeRestricted: 'rk_live_' + 'A6sD9fG2hJ5kL8zX1cV4bN7mQ0wE3rTy',
    stripePublishable: 'pk_live_' + 'P3qW6eR9tY2uI5oA8sD1fG4hJ7kL0zXc',
    supabaseServiceJwt: `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ iss: 'supabase', ref: 'mockproj', role: 'service_role' })}.${jwtSig}`,
    supabaseAnonJwt: `${b64u({ alg: 'HS256', typ: 'JWT' })}.${b64u({ iss: 'supabase', ref: 'mockproj', role: 'anon' })}.${jwtSig}`,
    supabaseSecret: 'sb_secret_' + 'T8yU1iO4pA7sD0fG3hJ6kL9zX2cV5bN8mQ',
    supabasePub: 'sb_publishable_' + 'E5rT8yU1iO4pA7sD0fG3hJ6kL9zX2cV',
    githubClassic: 'ghp_' + 'Q7xN4cV8pL3dF6hJ1sB5uT0yZaR9wK2m',
    githubFine: 'github_pat_' + '7mQ2wE9rT4yU8iO1pA6sD3fG5hJ0kLzXcV',
    awsKeyId: 'AKIA' + 'A1B2C3D4E5F6G7H8',
    awsSecret: 'wJalrXUtnFEMI/' + 'K7MDENG/bPxRfiCY' + 'MOCKTEST99',
    resendKey: 're_' + 'Y6uI9oP2aS5dF8gH1jK4lZ7xC0vB3nM',
    sendgridKey: 'SG.' + 'T8yU1iO4pA7sD0fG3hJ6kL9z' + '.' + 'Q7xN4cV8pL3dF6hJ1sB5uT0yZaR9wK2m',
    slackToken: 'xoxb-' + '84273196-' + 'Qw8Er5Ty2Ui9Op4As7Df6Gh1Jk3Lm0Zx',
    firebaseBrowserKey: 'AIza' + 'Qw8Er5Ty2Ui9Op4As7Df6Gh1Jk3Lm0Zx9By',
    dbUri: 'postgres://app_admin:MockSuperSecretPass99@db.internal-mock.org:5432/prod'
  };
}

function createKv() {
  const values = new Map();
  return {
    async get(key) { return values.get(key) || null; },
    async put(key, value) { values.set(key, value); },
    async delete(key) { values.delete(key); }
  };
}

function dnsJsonResponse(records) {
  return new Response(JSON.stringify({ Status: 0, Answer: records }), {
    status: 200,
    headers: { 'Content-Type': 'application/dns-json' }
  });
}

test('detects OpenAI, Anthropic, Stripe, Supabase service_role, GitHub, AWS, Resend, SendGrid, Slack, and DB URIs with strict masking', () => {
  const creds = syntheticSecrets();
  const sampleBundle = `
    const VITE_OPENAI_API_KEY = "${creds.openaiProj}";
    const legacyAi = "${creds.openaiLegacy}";
    const claudeKey = "${creds.anthropic}";
    const stripeLive = "${creds.stripeLive}";
    const stripeTest = "${creds.stripeTest}";
    const stripeRk = "${creds.stripeRestricted}";
    const supaService = "${creds.supabaseServiceJwt}";
    const supaSecret = "${creds.supabaseSecret}";
    const gh = "${creds.githubClassic}";
    const ghPat = "${creds.githubFine}";
    const awsConfig = { accessKeyId: "${creds.awsKeyId}", secretAccessKey: "${creds.awsSecret}" };
    const mailKey = "${creds.resendKey}";
    const sgKey = "${creds.sendgridKey}";
    const slackBot = "${creds.slackToken}";
    const databaseUrl = "${creds.dbUri}";
  `;

  const findings = scanTextForSecrets(sampleBundle, '/assets/app-test.js');
  const ruleIds = new Set(findings.map((f) => f.ruleId));

  assert.equal(ruleIds.has('openai-project-secret'), true);
  assert.equal(ruleIds.has('openai-legacy-secret'), true);
  assert.equal(ruleIds.has('anthropic-api-key'), true);
  assert.equal(ruleIds.has('stripe-live-secret'), true);
  assert.equal(ruleIds.has('stripe-test-secret'), true);
  assert.equal(ruleIds.has('supabase-service-role-jwt'), true);
  assert.equal(ruleIds.has('supabase-secret-key'), true);
  assert.equal(ruleIds.has('github-token'), true);
  assert.equal(ruleIds.has('aws-access-key-id'), true);
  assert.equal(ruleIds.has('aws-secret-access-key'), true);
  assert.equal(ruleIds.has('resend-api-key'), true);
  assert.equal(ruleIds.has('sendgrid-api-key'), true);
  assert.equal(ruleIds.has('slack-token'), true);
  assert.equal(ruleIds.has('database-connection-string'), true);

  const serialized = JSON.stringify(findings);
  for (const [label, secretValue] of Object.entries(creds)) {
    if (['stripePublishable', 'supabaseAnonJwt', 'supabasePub', 'firebaseBrowserKey'].includes(label)) continue;
    assert.equal(serialized.includes(secretValue), false, `Unmasked secret leaked for ${label}`);
  }
  assert.equal(serialized.includes('MockSuperSecretPass99'), false);
});

test('prevents false positives on VITE public vars, Stripe publishable keys, Supabase anon JWT, and Firebase client config', () => {
  const creds = syntheticSecrets();
  const safeFrontendBundle = `
    const env = {
      VITE_API_URL: "https://api.example.org/v1",
      VITE_STRIPE_PK: "${creds.stripePublishable}",
      VITE_SUPABASE_ANON_KEY: "${creds.supabaseAnonJwt}",
      VITE_SUPABASE_PUB_KEY: "${creds.supabasePub}"
    };
    const firebaseConfig = {
      apiKey: "${creds.firebaseBrowserKey}",
      authDomain: "myapp.firebaseapp.com",
      projectId: "myapp",
      messagingSenderId: "1234567890"
    };
    function re_render_component_state(re_hydrate_ui_state) {
      return { type: "password", placeholder: "Enter your password", label: "Confirm password" };
    }
  `;

  const findings = scanTextForSecrets(safeFrontendBundle, '/assets/safe-app.js');
  const nonInformational = findings.filter((f) => f.classification !== 'informational');
  assert.equal(nonInformational.length, 0, `Unexpected non-informational findings: ${JSON.stringify(nonInformational)}`);

  const ruleIds = new Set(findings.map((f) => f.ruleId));
  assert.equal(ruleIds.has('stripe-publishable-key'), true);
  assert.equal(ruleIds.has('supabase-anon-jwt'), true);
  assert.equal(ruleIds.has('supabase-publishable-key'), true);
  assert.equal(ruleIds.has('firebase-public-client-key'), true);
  assert.equal(ruleIds.has('resend-api-key'), false);
});

test('extracts fetch, axios, XMLHttpRequest, GraphQL, Supabase, WebSocket, and VITE_API_URL endpoints cleanly', () => {
  const bundleCode = `
    const VITE_API_BASE_URL = "https://api.example.org";
    const api = axios.create({ baseURL: "https://backend.example.org" });
    fetch("https://api.example.org/api/users");
    fetch("/api/orders", { method: "POST", body: JSON.stringify({}) });
    axios.post("/api/auth/login", {});
    axios.get("/api/products");
    const xhr = new XMLHttpRequest();
    xhr.open("DELETE", "/api/sessions/current");
    const gql = "https://api.example.org/graphql";
    const supabaseUrl = "https://mockprojref.supabase.co/rest/v1/profiles";
    const ws = new WebSocket("wss://realtime.example.org/ws");
  `;

  const discovered = discoverApiEndpointsInText(bundleCode, '/assets/main-123.js');
  const paths = discovered.endpoints.map((e) => `${e.method || 'STATIC'} ${e.path}`);

  assert.equal(discovered.apiBases.some((b) => b.baseUrl === 'https://api.example.org' && b.configVariable === 'VITE_API_BASE_URL'), true);
  assert.equal(discovered.apiBases.some((b) => b.baseUrl === 'https://backend.example.org' && b.configVariable === 'axios.create.baseURL'), true);
  assert.equal(paths.some((p) => p.includes('GET /api/users')), true);
  assert.equal(paths.some((p) => p.includes('POST /api/orders')), true);
  assert.equal(paths.some((p) => p.includes('POST /api/auth/login')), true);
  assert.equal(paths.some((p) => p.includes('DELETE /api/sessions/current')), true);
  assert.equal(discovered.endpoints.some((e) => e.category === 'GraphQL' && e.path.includes('/graphql')), true);
  assert.equal(discovered.endpoints.some((e) => e.category === 'Supabase' && e.baseUrl.includes('mockprojref.supabase.co')), true);
  assert.equal(discovered.endpoints.some((e) => e.category === 'WebSocket' && e.baseUrl.startsWith('wss://realtime.example.org')), true);
  assert.equal(discovered.endpoints.every((e) => e.classification === 'informational' && e.severity === 'Informational'), true);
});

test('enforces same-origin bundle restriction, blocks cross-origin redirects, and rejects private IPs', async () => {
  const creds = syntheticSecrets();
  const requests = [];

  globalThis.fetch = async (input) => {
    const url = new URL(input);
    requests.push(url.href);

    if (url.hostname === 'cloudflare-dns.com') {
      const name = url.searchParams.get('name');
      const type = url.searchParams.get('type');
      if (name === 'private.example.org') {
        return dnsJsonResponse(type === 'A' ? [{ type: 1, data: '10.0.0.15' }] : []);
      }
      return dnsJsonResponse(type === 'A' ? [{ type: 1, data: '93.184.216.34' }] : []);
    }

    if (url.href === 'https://example.org/') {
      return new Response(`
        <!doctype html>
        <html>
          <head>
            <link rel="modulepreload" href="/assets/chunk-a.js" />
            <script src="https://cdn.thirdparty.test/vendor.js"></script>
          </head>
          <body>
            <script type="module" src="/assets/index.js"></script>
            <script src="/assets/redirect-out.js"></script>
          </body>
        </html>
      `, { status: 200, headers: { 'Content-Type': 'text/html' } });
    }

    if (url.href === 'https://example.org/assets/index.js') {
      return new Response(`const stripe="${creds.stripeLive}"; fetch("/api/health");`, {
        status: 200,
        headers: { 'Content-Type': 'application/javascript' }
      });
    }

    if (url.href === 'https://example.org/assets/chunk-a.js') {
      return new Response(`export const api = "https://api.example.org/graphql";`, {
        status: 200,
        headers: { 'Content-Type': 'application/javascript' }
      });
    }

    if (url.href === 'https://example.org/assets/redirect-out.js') {
      return new Response(null, { status: 302, headers: { Location: 'https://outside.test/malicious.js' } });
    }

    throw new Error(`Unexpected outbound fetch to ${url.href}`);
  };

  // 1. Private IP target rejected before any HTTP request
  await assert.rejects(
    () => executeSecretScan({ url: 'https://private.example.org/', authorized: true }),
    /non-public address/i
  );
  assert.equal(requests.some((href) => href.includes('private.example.org') && !href.includes('cloudflare-dns.com')), false);

  // 2. Same-origin scan executes without requesting third-party CDN or cross-origin redirect target
  const result = await executeSecretScan({ url: 'https://example.org/', authorized: true });
  assert.equal(requests.some((href) => href.includes('cdn.thirdparty.test')), false);
  assert.equal(requests.some((href) => href.includes('outside.test')), false);
  assert.equal(result.summary.jsFilesInspected, 2);
  assert.equal(result.summary.confirmedSecrets, 1);
  assert.equal(result.findings[0].maskedEvidence.includes('sk_live_************'), true);
  assert.equal(JSON.stringify(result).includes(creds.stripeLive), false);
  assert.equal(result.coverage.skippedFiles.some((f) => f.url.includes('cdn.thirdparty.test')), true);
  assert.equal(result.coverage.skippedFiles.some((f) => f.url.includes('redirect-out.js')), true);
});

test('handles oversized bundles, timeouts, and partial inspection gracefully', async () => {
  globalThis.fetch = async (input) => {
    const url = new URL(input);
    if (url.hostname === 'cloudflare-dns.com') {
      const type = url.searchParams.get('type');
      return dnsJsonResponse(type === 'A' ? [{ type: 1, data: '93.184.216.34' }] : []);
    }
    if (url.href === 'https://example.org/') {
      return new Response(`
        <script src="/assets/ok.js"></script>
        <script src="/assets/huge.js"></script>
      `, { status: 200 });
    }
    if (url.href === 'https://example.org/assets/ok.js') {
      return new Response(`fetch("/api/status");`, { status: 200 });
    }
    if (url.href === 'https://example.org/assets/huge.js') {
      return new Response('x'.repeat(200), {
        status: 200,
        headers: { 'Content-Length': '99999999' }
      });
    }
    throw new Error(`Unexpected fetch ${url.href}`);
  };

  const oversizedRes = await executeSecretScan({
    url: 'https://example.org/',
    authorized: true,
    limits: { ...SECRET_SCAN_LIMITS, MAX_SINGLE_BUNDLE_BYTES: 1024 }
  });
  assert.equal(oversizedRes.summary.outcome, 'resource_limits_reached');
  assert.equal(oversizedRes.summary.jsFilesInspected, 1);
  assert.equal(oversizedRes.coverage.skippedFiles.some((f) => f.path === '/assets/huge.js'), true);

  // Partial failure (HTTP 500 on one bundle)
  globalThis.fetch = async (input) => {
    const url = new URL(input);
    if (url.hostname === 'cloudflare-dns.com') {
      const type = url.searchParams.get('type');
      return dnsJsonResponse(type === 'A' ? [{ type: 1, data: '93.184.216.34' }] : []);
    }
    if (url.href === 'https://example.org/') {
      return new Response('<script src="/assets/ok.js"></script><script src="/assets/missing.js"></script>', { status: 200 });
    }
    if (url.href === 'https://example.org/assets/ok.js') {
      return new Response('fetch("/api/items");', { status: 200 });
    }
    if (url.href === 'https://example.org/assets/missing.js') {
      return new Response('Not found', { status: 404 });
    }
    throw new Error(`Unexpected fetch ${url.href}`);
  };
  const partialRes = await executeSecretScan({ url: 'https://example.org/', authorized: true });
  assert.equal(partialRes.summary.outcome, 'partial_inspection');
  assert.equal(partialRes.summary.jsFilesInspected, 1);

  // Timeout on bundle
  globalThis.fetch = async (input) => {
    const url = new URL(input);
    if (url.hostname === 'cloudflare-dns.com') {
      const type = url.searchParams.get('type');
      return dnsJsonResponse(type === 'A' ? [{ type: 1, data: '93.184.216.34' }] : []);
    }
    if (url.href === 'https://example.org/') {
      return new Response('<script src="/assets/slow.js"></script>', { status: 200 });
    }
    if (url.href === 'https://example.org/assets/slow.js') {
      const err = new Error('Timed out');
      err.name = 'TimeoutError';
      throw err;
    }
    throw new Error(`Unexpected fetch ${url.href}`);
  };
  const timeoutRes = await executeSecretScan({ url: 'https://example.org/', authorized: true });
  assert.equal(timeoutRes.summary.outcome, 'scan_interrupted');
});

test('bounds attempted bundle downloads and redacts tokens from asset and endpoint URLs', async () => {
  let requestedBundles = 0;
  let html = '';
  const privateValue = 'query-token-that-must-never-appear-123456789';
  globalThis.fetch = async (input) => {
    const url = new URL(input);
    if (url.hostname === 'cloudflare-dns.com') {
      const type = url.searchParams.get('type');
      return dnsJsonResponse(type === 'A' ? [{ type: 1, data: '93.184.216.34' }] : []);
    }
    if (url.href === 'https://example.org/') return new Response(html, { status: 200 });
    if (url.hostname === 'example.org' && url.pathname.endsWith('.js')) {
      requestedBundles += 1;
      return new Response('Not found', { status: 404 });
    }
    throw new Error(`Unexpected fetch to ${url.href}`);
  };

  html = Array.from({ length: 80 }, (_, index) => `<script src="/assets/missing-${index}.js"></script>`).join('');
  const boundedResult = await executeSecretScan({ url: 'https://example.org/', authorized: true });
  assert.equal(requestedBundles, SECRET_SCAN_LIMITS.MAX_BUNDLES);
  assert.equal(boundedResult.summary.outcome, 'resource_limits_reached');
  assert.equal(boundedResult.summary.totalAssetsDiscovered, 1 + 80);

  requestedBundles = 0;
  html = `<script src="/assets/app.js?download_token=${privateValue}"></script>`;
  globalThis.fetch = async (input) => {
    const url = new URL(input);
    if (url.hostname === 'cloudflare-dns.com') {
      const type = url.searchParams.get('type');
      return dnsJsonResponse(type === 'A' ? [{ type: 1, data: '93.184.216.34' }] : []);
    }
    if (url.href === 'https://example.org/') return new Response(html, { status: 200 });
    if (url.hostname === 'example.org' && url.pathname === '/assets/app.js') {
      return new Response(`fetch("https://user:${privateValue}@api.example.net/api/items?access_token=${privateValue}&page=1");`, { status: 200 });
    }
    throw new Error(`Unexpected fetch to ${url.href}`);
  };
  const redactedResult = await executeSecretScan({ url: 'https://example.org/', authorized: true });
  const serialized = JSON.stringify(redactedResult);
  assert.equal(serialized.includes(privateValue), false);
  assert.equal(serialized.includes('user:'), false);
  assert.equal(serialized.includes('access_token='), true);
  assert.equal(serialized.includes('REDACTED'), true);
});
