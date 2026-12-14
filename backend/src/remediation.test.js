import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildAiFixPrompt,
  buildMaxMarkdownReport,
  buildMaxZipBundleFiles,
  buildProMarkdownReport,
  buildRemediationMarkdownReport,
  buildRemediationSnippets
} from '../../src/services/remediationBuilder.js';
import { createZipArchive } from './zipBuilder.js';

function assertSequentialH2Headings(markdown, expectedCount) {
  const h2s = [...markdown.matchAll(/^## (\d+)\.\s+(.+)$/gm)].map((m) => Number(m[1]));
  assert.equal(h2s.length, expectedCount, `Expected ${expectedCount} sequential H2 headings, got ${JSON.stringify(h2s)}`);
  for (let i = 0; i < expectedCount; i += 1) {
    assert.equal(h2s[i], i + 1, `Heading #${i + 1} out of sequence: got ${h2s[i]}`);
  }
}

function assertAllCodeBlocksHaveLanguageTags(markdown) {
  const lines = markdown.split('\n');
  let insideFence = false;
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith('```')) {
      if (!insideFence) {
        const lang = trimmed.slice(3).trim();
        assert.ok(lang.length > 0, `Bare code fence without language tag on line ${i + 1}: "${trimmed}"`);
        insideFence = true;
      } else {
        insideFence = false;
      }
    }
  }
  assert.equal(insideFence, false, 'Unclosed markdown code fence');
}

function buildSampleReport({ withSecret = true } = {}) {
  return {
    id: 'report-123',
    host: 'app.example.org',
    url: 'https://app.example.org/?session=DO_NOT_COPY_URL_TOKEN',
    assessedAt: '2026-12-07T08:00:00Z',
    risk: 'Medium',
    detectedInfrastructure: {
      cdn: 'Cloudflare',
      hosting: 'Cloudflare Edge / Proxy',
      server: 'cloudflare',
      confidence: 'High',
      signals: ['CF-Ray header', 'Cloudflare NS records']
    },
    http: {
      httpsAvailable: true,
      httpRedirectsToHttps: false,
      redirects: [
        { status: 301, url: 'https://app.example.org/', destination: 'https://www.app.example.org/' }
      ],
      httpRedirects: [
        { status: 301, from: 'http://app.example.org/', to: 'https://app.example.org/' }
      ],
      headers: [
        { name: 'strict-transport-security', value: '' },
        { name: 'content-security-policy', value: '' },
        { name: 'x-content-type-options', value: '' },
        { name: 'x-frame-options', value: '' },
        { name: 'referrer-policy', value: '' },
        { name: 'permissions-policy', value: '' }
      ],
      extraHeaders: {
        server: 'nginx/1.24.0',
        'x-powered-by': 'Express',
        'access-control-allow-origin': '*'
      },
      extraChecks: {
        techStackLeakage: { server: 'nginx/1.24.0', xPoweredBy: 'Express', versionedServer: true, disclosed: true, headers: ['Server: nginx/1.24.0', 'X-Powered-By: Express'] },
        cookies: { count: 1, insecureCount: 1, items: [{ name: 'sid', httpOnly: false, secure: false, sameSite: null, missingFlags: ['Secure', 'HttpOnly', 'SameSite'] }] },
        hsts: { present: false, raw: '', maxAge: null, hasMinMaxAge: false, includeSubDomains: false, preload: false, preloadReady: false },
        cors: { allowOrigin: '*', allowCredentials: false, wildcardDetected: true },
        cspReportOnly: null
      }
    },
    dns: {
      a: ['104.21.1.1'],
      aaaa: [],
      ns: ['ns1.cloudflare.com.'],
      mx: ['10 mail.app.example.org.'],
      caa: []
    },
    issues: [
      { id: 'hsts-missing', severity: 'Medium', category: 'Transport security', title: 'HSTS header not observed', recommendation: 'Enable HSTS.' },
      { id: 'content-type-options-missing', severity: 'Low', category: 'Browser protections', title: 'MIME sniffing protection not observed', recommendation: 'Set X-Content-Type-Options: nosniff.' },
      { id: 'csp-missing', severity: 'Medium', category: 'Browser protections', title: 'Content Security Policy not observed', recommendation: 'Deploy CSP in Report-Only mode first.' }
    ],
    secretScan: {
      scanId: 'scan-1',
      scannedAt: '2026-12-07T08:01:00Z',
      targetUrl: 'https://app.example.org/',
      durationMs: 420,
      summary: {
        totalFindings: withSecret ? 1 : 0,
        confirmedSecrets: withSecret ? 1 : 0,
        sensitiveConfigs: 0,
        criticalCount: withSecret ? 1 : 0,
        highCount: 0,
        mediumCount: 0,
        lowCount: 0,
        informationalKeyCount: 0,
        apiEndpointCount: 1,
        apiBaseUrlCount: 1,
        jsFilesInspected: 3,
        totalAssetsInspected: 4,
        totalAssetsDiscovered: 4,
        scanCoveragePercent: 100,
        outcome: withSecret ? 'potential_credentials_detected' : 'no_secrets_detected',
        statusLabel: withSecret ? 'Potential credentials detected' : 'No potential secrets detected'
      },
      apiInventory: {
        apiBases: [{ baseUrl: 'https://api.example.org', category: 'REST / Backend API', sourceFile: '/assets/index.js', configVariable: 'VITE_API_URL', confidence: 'High', line: 12 }],
        endpoints: [{ method: 'POST', path: '/api/checkout?token=DO_NOT_COPY_ENDPOINT_TOKEN', baseUrl: 'https://api.example.org', category: 'REST / Backend API', sourceFile: '/assets/index.js', confidence: 'High', line: 24 }]
      },
      findings: withSecret ? [
        {
          id: 'stripe-live-secret-1',
          ruleId: 'stripe-live-secret',
          provider: 'Stripe',
          classification: 'confirmed_secret',
          severity: 'Critical',
          confidence: 'High',
          title: 'Potential Stripe live secret key exposed',
          file: '/assets/index.js',
          line: 42,
          offset: 1024,
          maskedEvidence: 'sk_live_************ABCD',
          rawValue: 'sk_live_DO_NOT_COPY_INTO_PROMPT',
          explanation: 'Stripe secret key pattern detected.',
          recommendation: 'Revoke and move server-side.'
        }
      ] : [],
      recommendations: withSecret ? [
        { id: 'rotate', priority: 'Critical', title: 'Rotate credentials', detail: 'Revoke exposed Stripe key.' }
      ] : [],
      coverage: {
        htmlUrl: 'https://app.example.org/',
        htmlStatus: 200,
        htmlBytes: 2048,
        inspectedFiles: [{ url: 'https://app.example.org/assets/index.js', path: '/assets/index.js', bytes: 2048, status: 200, scriptType: 'module' }],
        skippedFiles: [{ url: 'https://cdn.example.org/app.js?token=DO_NOT_COPY_ASSET_TOKEN', path: '/app.js', reason: 'Third-party origin excluded (same-origin restriction)' }],
        limitations: ['Automated scanning cannot guarantee discovery of every hidden credential.']
      }
    },
    maxAudit: {
      auditId: 'max-1',
      host: 'app.example.org',
      auditedAt: '2026-12-07T08:02:00Z',
      routes: [
        { path: '/login', status: 200, reachable: true, notes: 'Login route reachable' },
        { path: '/api', status: 404, reachable: false, notes: 'Returned HTTP 404' },
        { path: '/robots.txt', status: 200, reachable: true, notes: '1 Disallow rule(s) listed' },
        { path: '/sitemap.xml', status: 200, reachable: true, notes: '5 <loc> URL(s) advertised' }
      ],
      sourceMaps: {
        checkedCount: 1,
        exposedCount: 1,
        exposedMaps: [{ bundlePath: '/assets/index.js', mapPath: '/assets/index.js.map', mapUrl: 'https://app.example.org/assets/index.js.map', status: 200, bytes: 4096, exposed: true }]
      },
      tlsAudit: {
        httpsAvailable: true,
        issuer: "Let's Encrypt (E6)",
        expiryDate: '2027-03-01T00:00:00.000Z',
        daysRemaining: 82,
        negotiatedTlsVersion: 'TLS 1.3 (edge-negotiated HTTPS, TLS 1.2 fallback)',
        hstsPreload: { ready: false, missingRequirements: ['Strict-Transport-Security header'] }
      },
      emailAudit: {
        domain: 'app.example.org',
        spf: { present: true, record: 'v=spf1 include:_spf.google.com ~all', policy: '~all', status: 'Configured (~all Soft Fail)' },
        dkim: { detectedSelectors: [], status: 'No common selector detected', advisory: 'Verify custom selector.' },
        dmarc: { present: false, record: null, policy: 'missing', status: 'Missing' },
        remediationTemplates: {
          spf: 'TXT  @  "v=spf1 include:_spf.your-mail-provider.com -all"',
          dmarc: 'TXT  _dmarc.app.example.org  "v=DMARC1; p=quarantine; adkim=s; aspf=s; rua=mailto:dmarc@app.example.org; pct=100"',
          dkim: '# Enable DKIM signing'
        }
      }
    }
  };
}

test('generates Report-Only CSP templates across all 5 platforms and compliant Pro report + dynamic AI prompt', () => {
  const mockReport = buildSampleReport({ withSecret: true });
  const snippets = buildRemediationSnippets(mockReport);
  assert.deepEqual(snippets.map((s) => s.id), ['cloudflare', 'apache', 'nginx', 'vercel', 'netlify']);

  for (const snippet of snippets) {
    assert.match(snippet.code, /Content-Security-Policy-Report-Only/, `${snippet.id} must default to Report-Only CSP`);
  }

  const cloudflare = snippets.find((s) => s.id === 'cloudflare').code;
  const apache = snippets.find((s) => s.id === 'apache').code;
  const nginx = snippets.find((s) => s.id === 'nginx').code;
  const vercel = JSON.parse(snippets.find((s) => s.id === 'vercel').code);
  const netlify = snippets.find((s) => s.id === 'netlify').code;

  assert.match(cloudflare, /Always Use HTTPS/);
  assert.match(cloudflare, /https:\/\/api\.example\.org/);
  assert.match(cloudflare, /CAA/);
  assert.match(apache, /WordPress Compatibility Warning/);
  assert.match(apache, /RewriteRule/);
  assert.match(nginx, /return 301 https/);
  assert.equal(Array.isArray(vercel.headers), true);
  assert.equal(vercel.headers[0].headers.some((h) => h.key === 'Content-Security-Policy-Report-Only'), true);
  assert.match(netlify, /Content-Security-Policy-Report-Only:/);

  // Pro Markdown report structure, sequential numbering 1..6, syntax highlighting, no Pending/Not run
  const proMd = buildProMarkdownReport(mockReport);
  assert.match(proMd, /^# TesterScan Pro Security & Remediation Report — app\.example\.org/m);
  assertSequentialH2Headings(proMd, 6);
  assertAllCodeBlocksHaveLanguageTags(proMd);
  assert.doesNotMatch(proMd, /Pending Pro scan execution|Not run/i);
  assert.match(proMd, /## 1\. Assessment Summary & Priority Matrix/);
  assert.match(proMd, /Zero-Risk Quick Wins/);
  assert.match(proMd, /Test-First Changes/);
  assert.match(proMd, /## 2\. Observed Live Headers & DNS Baseline/);
  assert.match(proMd, /## 3\. Frontend API Endpoint Inventory/);
  assert.match(proMd, /## 4\. Redacted Client-Side Secret Exposure Findings/);
  assert.match(proMd, /## 5\. Platform-Specific Configuration Templates \(Report-Only CSP\)/);
  assert.match(proMd, /## 6\. Verification Commands & Rollback Checklist/);
  assert.match(proMd, /curl -sI https:\/\/app\.example\.org\//);
  assert.match(proMd, /sk_live_\*{12}ABCD/);

  // Dynamic AI prompt with secrets > 0 includes credential rotation guidance & populated redirects
  const promptWithSecret = buildAiFixPrompt(mockReport, { tier: 'pro' });
  assert.match(promptWithSecret, /"plan": "Pro"/);
  assert.match(promptWithSecret, /"cdn": "Cloudflare"/);
  assert.match(promptWithSecret, /"from": "http:\/\/app\.example\.org\/"/);
  assert.match(promptWithSecret, /"to": "https:\/\/app\.example\.org\/"/);
  assert.match(promptWithSecret, /"from": "https:\/\/app\.example\.org\/"/);
  assert.match(promptWithSecret, /"to": "https:\/\/www\.app\.example\.org\/"/);
  assert.match(promptWithSecret, /revoke and rotate each exposed credential/i);
  assert.match(promptWithSecret, /\/api\/checkout\?token=\[REDACTED\]/);
  assert.doesNotMatch(promptWithSecret, /sk_live_DO_NOT_COPY_INTO_PROMPT/);
  assert.doesNotMatch(promptWithSecret, /DO_NOT_COPY_(?:URL|ENDPOINT|ASSET)_TOKEN/);

  // Dynamic AI prompt with 0 secrets OMITS credential rotation paragraph & Pro report shows clean 0-findings message
  const cleanReport = buildSampleReport({ withSecret: false });
  const cleanProMd = buildRemediationMarkdownReport(cleanReport, { tier: 'pro' });
  assert.match(cleanProMd, /Scanned 3 JS bundles — 0 exposed secrets detected\./);

  const cleanPrompt = buildAiFixPrompt(cleanReport, { tier: 'pro' });
  assert.doesNotMatch(cleanPrompt, /revoke and rotate each exposed credential/i);
  assert.match(cleanPrompt, /Scanned 3 JS bundles — 0 exposed secrets detected\./);
});

test('generates Max report with exclusive sections, 0-100 score, zero Pro branding leaks, and valid 9-file ZIP bundle', () => {
  const mockReport = buildSampleReport({ withSecret: false });
  const maxMd = buildMaxMarkdownReport(mockReport);

  assert.match(maxMd, /^# TesterScan Max Security & Remediation Report — app\.example\.org/m);
  assert.doesNotMatch(maxMd, /\bPro\b/, 'Max report must not contain leftover standalone "Pro" branding');
  assert.doesNotMatch(maxMd, /Pending|Not run/i);
  assertSequentialH2Headings(maxMd, 11);
  assertAllCodeBlocksHaveLanguageTags(maxMd);

  // Max-exclusive sections
  assert.match(maxMd, /## 1\. Executive Summary & Security Score/);
  assert.match(maxMd, /\/ 100\*\* \(Grade/);
  assert.match(maxMd, /Top 3 Priority Actions/);
  assert.match(maxMd, /## 4\. Multi-Route & Source Map Audit/);
  assert.match(maxMd, /\/assets\/index\.js\.map/);
  assert.match(maxMd, /## 5\. Full TLS \/ SSL & HSTS Preload Audit/);
  assert.match(maxMd, /Let's Encrypt/);
  assert.match(maxMd, /## 6\. Email & Domain Spoofing Audit \(SPF, DKIM, DMARC\)/);
  assert.match(maxMd, /v=spf1 include:_spf\.google\.com ~all/);
  assert.match(maxMd, /## 10\. CI\/CD Secret Guardrails/);
  assert.match(maxMd, /gitleaks\/gitleaks-action@v2/);
  assert.match(maxMd, /## 11\. Automated Verification Script & Rollback Checklist/);
  assert.match(maxMd, /#!\/usr\/bin\/env bash/);
  assert.match(maxMd, /Scanned 3 JS bundles — 0 exposed secrets detected\./);

  const maxPrompt = buildAiFixPrompt(mockReport, { tier: 'max' });
  assert.match(maxPrompt, /"plan": "Max"/);
  assert.doesNotMatch(maxPrompt, /\bPro\b/, 'Max AI prompt must not contain leftover standalone "Pro" branding');
  assert.match(maxPrompt, /maxAudit/);

  // Verify 9-file ZIP bundle structure
  const bundleFiles = buildMaxZipBundleFiles(mockReport);
  assert.deepEqual(bundleFiles.map((f) => f.name), [
    'max-report.md',
    'vercel.json',
    '_headers',
    'nginx.conf',
    '.htaccess',
    'cloudflare-setup.txt',
    '.github/workflows/secret-scan.yml',
    '.pre-commit-config.yaml',
    'verify-headers.sh'
  ]);
  const zipBytes = createZipArchive(bundleFiles);
  assert.equal(zipBytes[0], 0x50); // 'P'
  assert.equal(zipBytes[1], 0x4b); // 'K'
  assert.equal(zipBytes[2], 0x03);
  assert.equal(zipBytes[3], 0x04);
  const zipText = new TextDecoder('latin1').decode(zipBytes);
  for (const file of bundleFiles) {
    assert.ok(zipText.includes(file.name), `ZIP archive should contain ${file.name}`);
  }
});
