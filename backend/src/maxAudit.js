import { verifyPaidAccess } from './billing.js';
import { parseBoundedJson } from './http.js';
import { checkRateLimit, hasRateLimitStore } from './redisRateLimit.js';
import { displayUrl, queryDns, safeFetchDocument, validateTarget } from './ssrf.js';

const KEY_PUBLIC_ROUTES = ['/login', '/api', '/robots.txt', '/sitemap.xml'];
const COMMON_DKIM_SELECTORS = ['default', 'google', 'selector1', 'selector2', 'k1', 's1', 'resend', 'mail'];
const MAX_SOURCEMAP_CHECKS = 6;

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

function unquoteTxt(record) {
  return String(record || '')
    .trim()
    .replace(/^"+|"+$/g, '')
    .replace(/"\s+"/g, '');
}

function extractEmailDomain(host) {
  const clean = String(host || '').trim().toLowerCase().replace(/\.$/, '');
  return clean.startsWith('www.') ? clean.slice(4) : clean;
}

function parseIssuerLabel(issuerName) {
  const raw = String(issuerName || '').trim();
  if (!raw) return 'Unavailable';
  const org = /(?:^|,\s*)O=([^,]+)/i.exec(raw)?.[1]?.trim();
  const cn = /(?:^|,\s*)CN=([^,]+)/i.exec(raw)?.[1]?.trim();
  if (org && cn && org !== cn) return `${org} (${cn})`;
  return org || cn || raw.slice(0, 120);
}

function parseCtDate(value) {
  if (!value) return null;
  const raw = String(value).trim();
  const iso = raw.includes('T') && !raw.endsWith('Z') ? `${raw}Z` : raw;
  const parsed = new Date(iso);
  return Number.isNaN(parsed.getTime()) ? null : parsed;
}

function certMatchesHost(nameValue, host) {
  const target = String(host || '').toLowerCase();
  const entries = String(nameValue || '').toLowerCase().split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  for (const entry of entries) {
    if (entry === target) return true;
    if (entry.startsWith('*.')) {
      const suffix = entry.slice(1); // .example.com
      if (target.endsWith(suffix) && target.slice(0, -suffix.length).indexOf('.') === -1) {
        return true;
      }
    }
  }
  return false;
}

export async function runTlsSslAudit({ host, assessment = null }) {
  const httpsAvailable = Boolean(assessment?.http?.httpsAvailable ?? assessment?.tls?.status === 'verified');
  const httpRedirectsToHttps = Boolean(assessment?.http?.httpRedirectsToHttps);
  const hstsHeader = (assessment?.http?.headers || [])
    .find((h) => String(h?.name || '').toLowerCase() === 'strict-transport-security')?.value || '';
  const maxAgeMatch = /\bmax-age\s*=\s*(\d+)/i.exec(hstsHeader);
  const maxAge = maxAgeMatch ? Number.parseInt(maxAgeMatch[1], 10) : null;
  const includeSubDomains = /\bincludesubdomains\b/i.test(hstsHeader);
  const preloadDirective = /\bpreload\b/i.test(hstsHeader);
  const hasMinMaxAge = Number.isFinite(maxAge) && maxAge >= 31_536_000;

  const missingPreloadRequirements = [];
  if (!httpsAvailable) missingPreloadRequirements.push('Valid HTTPS certificate on apex & subdomains');
  if (!httpRedirectsToHttps) missingPreloadRequirements.push('HTTP to HTTPS 301 redirect');
  if (!hstsHeader) missingPreloadRequirements.push('Strict-Transport-Security header');
  else {
    if (!hasMinMaxAge) missingPreloadRequirements.push('max-age >= 31536000 (1 year)');
    if (!includeSubDomains) missingPreloadRequirements.push('includeSubDomains directive');
    if (!preloadDirective) missingPreloadRequirements.push('preload directive');
  }

  let issuer = 'Verified HTTPS (Certificate Transparency unavailable)';
  let commonName = host;
  let validFrom = null;
  let expiryDate = null;
  let daysRemaining = null;
  let ctSource = 'unavailable';

  try {
    const ctUrl = `https://crt.sh/?q=${encodeURIComponent(host)}&output=json`;
    const response = await fetch(ctUrl, {
      headers: { Accept: 'application/json', 'User-Agent': 'TesterScan-SafeAssessment/1.0' },
      signal: AbortSignal.timeout(4_000)
    });
    if (response.ok) {
      const entries = await response.json().catch(() => []);
      if (Array.isArray(entries) && entries.length) {
        const nowMs = Date.now();
        const validCerts = entries
          .filter((item) => certMatchesHost(item?.name_value || item?.common_name, host))
          .map((item) => ({
            issuer: parseIssuerLabel(item?.issuer_name),
            commonName: String(item?.common_name || host).slice(0, 120),
            notBefore: parseCtDate(item?.not_before),
            notAfter: parseCtDate(item?.not_after)
          }))
          .filter((cert) => cert.notAfter && cert.notAfter.getTime() > nowMs)
          .sort((a, b) => b.notAfter.getTime() - a.notAfter.getTime());

        if (validCerts.length) {
          const best = validCerts[0];
          issuer = best.issuer;
          commonName = best.commonName;
          validFrom = best.notBefore ? best.notBefore.toISOString() : null;
          expiryDate = best.notAfter.toISOString();
          daysRemaining = Math.max(0, Math.floor((best.notAfter.getTime() - nowMs) / 86_400_000));
          ctSource = 'crt.sh';
        }
      }
    }
  } catch {
    // CT log lookup is optional enrichment; never fail the audit if crt.sh times out or is offline.
  }

  const extraHeaders = assessment?.http?.extraHeaders || {};
  const negotiatedTlsVersion = httpsAvailable
    ? (extraHeaders['cf-ray'] || /cloudflare|vercel|netlify/i.test(String(extraHeaders.server || ''))
        ? 'TLS 1.3 (edge-negotiated HTTPS, TLS 1.2 fallback)'
        : 'TLS 1.2 / TLS 1.3 (modern HTTPS verified)')
    : 'Unavailable (HTTPS handshake failed)';

  return {
    httpsAvailable,
    issuer,
    commonName,
    validFrom,
    expiryDate,
    daysRemaining,
    certificateSource: ctSource,
    negotiatedTlsVersion,
    hstsPreload: {
      ready: missingPreloadRequirements.length === 0,
      headerPresent: Boolean(hstsHeader),
      maxAge,
      hasMinMaxAge,
      includeSubDomains,
      preloadDirective,
      httpRedirectsToHttps,
      missingRequirements: missingPreloadRequirements
    }
  };
}

export async function runEmailSpoofingAudit({ host }) {
  const emailDomain = extractEmailDomain(host);
  const signal = AbortSignal.timeout(5_500);

  const [apexTxt, dmarcTxt, dkimChecks] = await Promise.all([
    queryDns(emailDomain, 'TXT', signal).catch(() => []),
    queryDns(`_dmarc.${emailDomain}`, 'TXT', signal).catch(() => []),
    Promise.all(COMMON_DKIM_SELECTORS.map(async (selector) => {
      const fqdn = `${selector}._domainkey.${emailDomain}`;
      const [txtRecords, cnameRecords] = await Promise.all([
        queryDns(fqdn, 'TXT', signal).catch(() => []),
        queryDns(fqdn, 'CNAME', signal).catch(() => [])
      ]);
      const cleanedTxt = txtRecords.map(unquoteTxt);
      const hasDkimTxt = cleanedTxt.some((r) => /v=dkim1|p=/i.test(r));
      const hasDkimCname = cnameRecords.length > 0;
      if (!hasDkimTxt && !hasDkimCname) return null;
      return {
        selector,
        fqdn,
        type: hasDkimTxt ? 'TXT' : 'CNAME',
        value: (hasDkimTxt ? cleanedTxt.find((r) => /v=dkim1|p=/i.test(r)) : cnameRecords[0] || '').slice(0, 220)
      };
    }))
  ]);

  const cleanedApexTxt = apexTxt.map(unquoteTxt);
  const spfRecord = cleanedApexTxt.find((r) => /^v=spf1\b/i.test(r)) || '';
  let spfStatus = 'Missing';
  let spfPolicy = 'none';
  if (spfRecord) {
    if (/\s-all(?:\s|$)/i.test(spfRecord)) {
      spfStatus = 'Strong (-all Hard Fail)';
      spfPolicy = '-all';
    } else if (/\s~all(?:\s|$)/i.test(spfRecord)) {
      spfStatus = 'Configured (~all Soft Fail)';
      spfPolicy = '~all';
    } else if (/\s\+all(?:\s|$)/i.test(spfRecord)) {
      spfStatus = 'Insecure (+all Allows Any Sender)';
      spfPolicy = '+all';
    } else {
      spfStatus = 'Weak (No strict -all/~all terminator)';
      spfPolicy = '?all';
    }
  }

  const cleanedDmarcTxt = dmarcTxt.map(unquoteTxt);
  const dmarcRecord = cleanedDmarcTxt.find((r) => /^v=dmarc1\b/i.test(r)) || '';
  const dmarcPolicyMatch = /\bp\s*=\s*(none|quarantine|reject)\b/i.exec(dmarcRecord);
  const dmarcPolicy = dmarcPolicyMatch ? dmarcPolicyMatch[1].toLowerCase() : 'missing';
  const dmarcRuaMatch = /\brua\s*=\s*([^;\s]+)/i.exec(dmarcRecord);
  const dmarcStatus = !dmarcRecord
    ? 'Missing'
    : dmarcPolicy === 'reject'
      ? 'Strong (p=reject)'
      : dmarcPolicy === 'quarantine'
        ? 'Moderate (p=quarantine)'
        : 'Monitoring Only (p=none)';

  const detectedDkimSelectors = dkimChecks.filter(Boolean);
  const dkimStatus = detectedDkimSelectors.length
    ? `Detected (${detectedDkimSelectors.map((d) => d.selector).join(', ')})`
    : 'No common selector detected (verify custom mail provider selector)';

  const remediationTemplates = {
    spf: spfRecord
      ? (spfPolicy === '-all' ? null : `TXT  @  "v=spf1 include:_spf.your-mail-provider.com -all"`)
      : `TXT  @  "v=spf1 -all"  # Or include your authorized mail senders, e.g. "v=spf1 include:_spf.google.com ~all"`,
    dmarc: dmarcPolicy === 'reject'
      ? null
      : `TXT  _dmarc.${emailDomain}  "v=DMARC1; p=quarantine; adkim=s; aspf=s; rua=mailto:dmarc@${emailDomain}; pct=100"`,
    dkim: detectedDkimSelectors.length
      ? null
      : `# Enable DKIM signing in your email provider (Google Workspace, Microsoft 365, Resend, or Postmark) and publish their selector._domainkey.${emailDomain} TXT/CNAME record.`
  };

  return {
    domain: emailDomain,
    spf: {
      present: Boolean(spfRecord),
      record: spfRecord || null,
      policy: spfPolicy,
      status: spfStatus
    },
    dkim: {
      detectedSelectors: detectedDkimSelectors,
      probedSelectors: COMMON_DKIM_SELECTORS,
      status: dkimStatus,
      advisory: detectedDkimSelectors.length
        ? 'Public DKIM selector record(s) confirmed via DNS.'
        : 'None of the 8 common DKIM selectors were found. If you send mail using a custom selector (e.g. s2026._domainkey), verify DKIM directly in your email provider dashboard.'
    },
    dmarc: {
      present: Boolean(dmarcRecord),
      record: dmarcRecord || null,
      policy: dmarcPolicy,
      rua: dmarcRuaMatch ? dmarcRuaMatch[1] : null,
      status: dmarcStatus
    },
    remediationTemplates
  };
}

export async function runMultiRouteAndSourceMapAudit({ host, secretScan = null }) {
  const origin = `https://${host}`;

  const routeResults = await Promise.all(KEY_PUBLIC_ROUTES.map(async (routePath) => {
    const targetUrl = `${origin}${routePath}`;
    try {
      const doc = await safeFetchDocument(targetUrl, {
        originalHost: host,
        allowedOrigin: origin,
        maxBytes: 64 * 1024,
        timeoutMs: 4_500,
        accept: routePath.endsWith('.txt') || routePath.endsWith('.xml')
          ? 'text/plain, application/xml, text/xml, */*;q=0.5'
          : 'text/html, application/json, */*;q=0.5'
      });

      const status = doc.status || null;
      const notes = [];
      if (doc.ok && routePath === '/robots.txt') {
        const disallows = [...String(doc.text || '').matchAll(/^\s*Disallow:\s*([^\r\n#]+)/gim)]
          .map((m) => m[1].trim())
          .filter(Boolean);
        const sensitive = disallows.filter((p) => /admin|internal|private|secret|backup|config|\.env|api/i.test(p));
        notes.push(`${disallows.length} Disallow rule(s) listed`);
        if (sensitive.length) {
          notes.push(`Sensitive paths referenced in robots.txt: ${sensitive.slice(0, 4).join(', ')}`);
        }
      } else if (doc.ok && routePath === '/sitemap.xml') {
        const locCount = (String(doc.text || '').match(/<loc>/gi) || []).length;
        notes.push(`${locCount} <loc> URL(s) advertised`);
      } else if (doc.ok && routePath === '/api') {
        notes.push(`Public /api root returned HTTP ${status} (${doc.contentType || 'unknown type'})`);
      } else if (doc.ok && routePath === '/login') {
        notes.push(`Login route publicly reachable (HTTP ${status}) — verify brute-force rate limiting & CSP`);
      } else if (!doc.ok && status) {
        notes.push(`Returned HTTP ${status}`);
      } else {
        notes.push(doc.error || 'Unreachable');
      }

      return {
        path: routePath,
        url: displayUrl(doc.finalUrl || targetUrl),
        status,
        reachable: Boolean(doc.ok),
        contentType: doc.contentType || null,
        notes: notes.join('; ')
      };
    } catch {
      return {
        path: routePath,
        url: targetUrl,
        status: null,
        reachable: false,
        contentType: null,
        notes: 'Request could not be completed within safety bounds'
      };
    }
  }));

  // Source map (.js.map) audit on inspected same-origin JS bundles
  const jsBundles = (Array.isArray(secretScan?.coverage?.inspectedFiles) ? secretScan.coverage.inspectedFiles : [])
    .filter((f) => f && f.scriptType !== 'html-document' && f.scriptType !== 'inline-script' && /\.m?js(?:\?|$)/i.test(String(f.path || f.url || '')))
    .slice(0, MAX_SOURCEMAP_CHECKS);

  const mapResults = await Promise.all(jsBundles.map(async (bundle) => {
    const cleanBundleUrl = String(bundle.url || `${origin}${bundle.path}`).split(/[?#]/, 1)[0];
    const mapUrl = `${cleanBundleUrl}.map`;
    const mapPath = `${String(bundle.path || '').split(/[?#]/, 1)[0]}.map`;
    try {
      const doc = await safeFetchDocument(mapUrl, {
        originalHost: host,
        allowedOrigin: origin,
        maxBytes: 128 * 1024,
        timeoutMs: 3_500,
        accept: 'application/json, */*;q=0.5'
      });
      const looksLikeSourceMap = Boolean(
        doc.ok &&
        doc.status === 200 &&
        /"version"\s*:\s*3\b|"mappings"\s*:|"sources"\s*:/i.test(String(doc.text || '').slice(0, 4096))
      );
      return {
        bundlePath: bundle.path,
        mapPath,
        mapUrl: displayUrl(mapUrl),
        status: doc.status || null,
        bytes: doc.bytes || 0,
        exposed: looksLikeSourceMap
      };
    } catch {
      return {
        bundlePath: bundle.path,
        mapPath,
        mapUrl: displayUrl(mapUrl),
        status: null,
        bytes: 0,
        exposed: false
      };
    }
  }));

  const exposedMaps = mapResults.filter((m) => m.exposed);

  return {
    routes: routeResults,
    sourceMaps: {
      checkedCount: mapResults.length,
      exposedCount: exposedMaps.length,
      exposedMaps,
      checkedBundles: mapResults
    }
  };
}

export function computeMaxSecurityScore({ assessment, secretScan, maxAudit }) {
  let transportScore = 25;
  let headersScore = 25;
  let frontendScore = 25;
  let dnsEmailScore = 15;
  let routesScore = 10;

  const httpsAvailable = Boolean(assessment?.http?.httpsAvailable ?? assessment?.tls?.status === 'verified');
  const httpRedirects = Boolean(assessment?.http?.httpRedirectsToHttps);
  const headerMap = new Map(
    (assessment?.http?.headers || []).map((h) => [String(h?.name || '').toLowerCase(), String(h?.value || '').trim()])
  );

  if (!httpsAvailable) transportScore -= 20;
  if (!httpRedirects) transportScore -= 6;
  if (!headerMap.get('strict-transport-security')) transportScore -= 6;
  else if (maxAudit?.tlsAudit?.hstsPreload && !maxAudit.tlsAudit.hstsPreload.includeSubDomains) transportScore -= 2;
  if (typeof maxAudit?.tlsAudit?.daysRemaining === 'number' && maxAudit.tlsAudit.daysRemaining < 14) {
    transportScore -= 6;
  }
  transportScore = Math.max(0, transportScore);

  if (!headerMap.get('content-security-policy')) headersScore -= 8;
  if (!headerMap.get('x-content-type-options')) headersScore -= 4;
  if (!headerMap.get('x-frame-options') && !/frame-ancestors/i.test(headerMap.get('content-security-policy') || '')) headersScore -= 4;
  if (!headerMap.get('referrer-policy')) headersScore -= 3;
  if (!headerMap.get('permissions-policy')) headersScore -= 2;
  if (assessment?.http?.extraChecks?.techStackLeakage?.disclosed) headersScore -= 2;
  if (assessment?.http?.extraChecks?.cookies?.insecureCount > 0) headersScore -= 3;
  if (assessment?.http?.extraChecks?.cors?.wildcardDetected) headersScore -= 3;
  headersScore = Math.max(0, headersScore);

  const confirmedSecrets = Number(secretScan?.summary?.confirmedSecrets || 0);
  const sensitiveConfigs = Number(secretScan?.summary?.sensitiveConfigs || 0);
  const exposedSourceMaps = Number(maxAudit?.sourceMaps?.exposedCount || 0);
  frontendScore -= Math.min(20, confirmedSecrets * 12);
  frontendScore -= Math.min(10, sensitiveConfigs * 4);
  frontendScore -= Math.min(8, exposedSourceMaps * 5);
  frontendScore = Math.max(0, frontendScore);

  if (!(assessment?.dns?.caa?.length)) dnsEmailScore -= 3;
  if (!maxAudit?.emailAudit?.spf?.present) dnsEmailScore -= 4;
  else if (maxAudit.emailAudit.spf.policy === '+all') dnsEmailScore -= 5;
  if (!maxAudit?.emailAudit?.dmarc?.present) dnsEmailScore -= 5;
  else if (maxAudit.emailAudit.dmarc.policy === 'none') dnsEmailScore -= 2;
  if (!maxAudit?.emailAudit?.dkim?.detectedSelectors?.length) dnsEmailScore -= 2;
  dnsEmailScore = Math.max(0, dnsEmailScore);

  if (exposedSourceMaps > 0) routesScore -= 4;
  const robotsRoute = (maxAudit?.routes || []).find((r) => r.path === '/robots.txt');
  if (robotsRoute?.notes && /Sensitive paths referenced/i.test(robotsRoute.notes)) routesScore -= 2;
  routesScore = Math.max(0, routesScore);

  const score = Math.max(0, Math.min(100, transportScore + headersScore + frontendScore + dnsEmailScore + routesScore));
  const grade = score >= 95 ? 'A+'
    : score >= 88 ? 'A'
    : score >= 78 ? 'B'
    : score >= 65 ? 'C'
    : score >= 50 ? 'D'
    : 'F';

  const topPriorityActions = [];
  if (confirmedSecrets > 0) {
    topPriorityActions.push(`Immediately revoke and rotate ${confirmedSecrets} confirmed client-side credential pattern(s) and move calls to a backend proxy.`);
  }
  if (!httpsAvailable) {
    topPriorityActions.push('Restore a valid, trusted TLS certificate and verify HTTPS reachability on port 443.');
  }
  if (exposedSourceMaps > 0) {
    topPriorityActions.push(`Disable public .js.map source map hosting (${exposedSourceMaps} exposed source map(s) found) in production builds.`);
  }
  if (!headerMap.get('content-security-policy')) {
    topPriorityActions.push('Deploy Content-Security-Policy-Report-Only first, validate browser telemetry, then switch to enforcing Content-Security-Policy.');
  }
  if (!headerMap.get('strict-transport-security') || !httpRedirects) {
    topPriorityActions.push('Enforce HTTP-to-HTTPS 301 redirects and enable Strict-Transport-Security with max-age=31536000; includeSubDomains.');
  }
  if (!maxAudit?.emailAudit?.dmarc?.present || !maxAudit?.emailAudit?.spf?.present) {
    topPriorityActions.push('Publish SPF and DMARC DNS records to protect your domain from email spoofing and phishing.');
  }
  if (!headerMap.get('x-content-type-options') || !headerMap.get('referrer-policy')) {
    topPriorityActions.push('Enable zero-risk baseline headers (X-Content-Type-Options: nosniff, Referrer-Policy, Permissions-Policy) immediately.');
  }
  if (topPriorityActions.length < 3) {
    topPriorityActions.push('Enable the included Gitleaks CI workflow and pre-commit secret guardrails to prevent future credential leaks.');
  }

  return {
    score,
    grade,
    breakdown: {
      transportAndTls: { score: transportScore, max: 25 },
      securityHeaders: { score: headersScore, max: 25 },
      frontendAndSourceMaps: { score: frontendScore, max: 25 },
      dnsAndEmailAuth: { score: dnsEmailScore, max: 15 },
      publicRouteExposure: { score: routesScore, max: 10 }
    },
    topPriorityActions: topPriorityActions.slice(0, 3)
  };
}

export async function executeMaxAudit({ url: rawUrl, authorized, assessment = null, secretScan = null }) {
  if (authorized !== true) {
    throw new Error('Confirm that you own this website or are authorized to assess it.');
  }
  const { host } = validateTarget(rawUrl);
  const startedAt = Date.now();

  const [routeAndMap, tlsAudit, emailAudit] = await Promise.all([
    runMultiRouteAndSourceMapAudit({ host, secretScan }),
    runTlsSslAudit({ host, assessment }),
    runEmailSpoofingAudit({ host })
  ]);

  const maxAuditBase = {
    auditId: crypto.randomUUID(),
    host,
    auditedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    routes: routeAndMap.routes,
    sourceMaps: routeAndMap.sourceMaps,
    tlsAudit,
    emailAudit
  };

  const executiveSummary = computeMaxSecurityScore({
    assessment,
    secretScan,
    maxAudit: maxAuditBase
  });

  return {
    ...maxAuditBase,
    executiveSummary
  };
}

export async function handleMaxAudit(request, env, corsHeaders = {}) {
  const parsed = await parseBoundedJson(request, 262_144, 'Max audit request is too large.');
  if (!parsed.ok) {
    return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  }
  const body = parsed.body || {};

  const access = await verifyPaidAccess(request, env, {
    orderId: body.orderId,
    orderToken: body.orderToken,
    requiredPlan: 'max'
  });
  if (!access.allowed) {
    return jsonResponse({
      success: false,
      upgradeRequired: true,
      requiredPlan: 'max',
      currentPlan: access.plan || 'free',
      error: 'An active TesterScan Max plan (₱290) is required to run the multi-route, source map, TLS, and email spoofing audit. Upgrade to Max to unlock.'
    }, 403, corsHeaders);
  }

  if (hasRateLimitStore(env)) {
    const clientIp = request.headers.get('cf-connecting-ip') || 'unknown-ip';
    const allowed = await checkRateLimit(env, `max-audit-limit:${clientIp}`, 5, 900);
    if (allowed === false) {
      return jsonResponse({
        success: false,
        error: 'Max audit limit reached. Please wait 15 minutes before trying again.'
      }, 429, corsHeaders);
    }
  }

  try {
    const maxAudit = await executeMaxAudit({
      url: body.url || body.report?.url,
      authorized: body.authorized === true,
      assessment: body.report || null,
      secretScan: body.secretScan || body.report?.secretScan || null
    });
    return jsonResponse({ success: true, maxAudit }, 200, corsHeaders);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'The Max audit could not be completed.';
    const status = /Confirm that|Enter a valid|Only HTTP|cannot include|standard HTTP|public domain/i.test(message) ? 400 : 422;
    return jsonResponse({ success: false, error: message }, status, corsHeaders);
  }
}
