import {
  MAX_REDIRECTS,
  REQUEST_TIMEOUT_MS,
  displayUrl,
  getDnsRecords,
  isAllowedRedirectHost,
  validateTarget
} from './ssrf.js';
import { getAuthenticatedUser } from './auth.js';
import { parseBoundedJson } from './http.js';
import { checkRateLimit, hasRateLimitStore } from './redisRateLimit.js';
import { incrementDomainsScanned } from './stats.js';
import { saveUserAssessmentToDb } from './userAssessments.js';

const MAX_BODY_BYTES = 2_048;

const HEADER_KEYS = [
  'strict-transport-security',
  'content-security-policy',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy'
];

const EXTRA_HEADER_KEYS = [
  'content-security-policy-report-only',
  'server',
  'x-powered-by',
  'x-aspnet-version',
  'x-generator',
  'cf-ray',
  'x-vercel-id',
  'x-nf-request-id',
  'x-amz-cf-id',
  'via',
  'x-served-by',
  'access-control-allow-origin',
  'access-control-allow-credentials'
];

function readSetCookieHeaders(headers) {
  if (!headers) return [];
  if (typeof headers.getSetCookie === 'function') {
    const list = headers.getSetCookie();
    if (Array.isArray(list) && list.length) return list.slice(0, 12);
  }
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

function parseCookieFlags(rawCookies = []) {
  const items = [];
  for (const raw of rawCookies.slice(0, 12)) {
    const parts = String(raw || '').split(';').map((p) => p.trim()).filter(Boolean);
    if (!parts.length) continue;
    const eqIndex = parts[0].indexOf('=');
    const name = (eqIndex > 0 ? parts[0].slice(0, eqIndex) : parts[0]).trim().slice(0, 80);
    if (!name) continue;
    const attrs = parts.slice(1);
    const httpOnly = attrs.some((a) => /^httponly$/i.test(a));
    const secure = attrs.some((a) => /^secure$/i.test(a));
    const sameSiteAttr = attrs.find((a) => /^samesite\s*=/i.test(a));
    const sameSite = sameSiteAttr ? sameSiteAttr.split('=')[1]?.trim() || '' : '';
    const missingFlags = [];
    if (!secure) missingFlags.push('Secure');
    if (!httpOnly) missingFlags.push('HttpOnly');
    if (!sameSite) missingFlags.push('SameSite');
    items.push({
      name,
      httpOnly,
      secure,
      sameSite: sameSite || null,
      missingFlags
    });
  }
  const insecureCount = items.filter((c) => c.missingFlags.length > 0).length;
  return { count: items.length, insecureCount, items };
}

function parseHstsDetails(rawHeader) {
  const raw = String(rawHeader || '').trim();
  if (!raw) {
    return {
      present: false,
      raw: '',
      maxAge: null,
      hasMinMaxAge: false,
      includeSubDomains: false,
      preload: false,
      preloadReady: false
    };
  }
  const maxAgeMatch = /\bmax-age\s*=\s*(\d+)/i.exec(raw);
  const maxAge = maxAgeMatch ? Number.parseInt(maxAgeMatch[1], 10) : null;
  const includeSubDomains = /\bincludesubdomains\b/i.test(raw);
  const preload = /\bpreload\b/i.test(raw);
  const hasMinMaxAge = Number.isFinite(maxAge) && maxAge >= 31_536_000;
  return {
    present: true,
    raw: raw.slice(0, 256),
    maxAge: Number.isFinite(maxAge) ? maxAge : null,
    hasMinMaxAge,
    includeSubDomains,
    preload,
    preloadReady: Boolean(hasMinMaxAge && includeSubDomains && preload)
  };
}

export function detectInfrastructure({ dns = {}, extraHeaders = {} } = {}) {
  const nsList = (Array.isArray(dns?.ns) ? dns.ns : []).map((n) => String(n || '').toLowerCase());
  const aList = (Array.isArray(dns?.a) ? dns.a : []).map((a) => String(a || '').trim());
  const server = String(extraHeaders.server || '').trim();
  const serverLower = server.toLowerCase();
  const viaLower = String(extraHeaders.via || '').toLowerCase();
  const signals = [];

  if (extraHeaders['cf-ray'] || serverLower.includes('cloudflare') || nsList.some((n) => n.includes('cloudflare.com'))) {
    if (extraHeaders['cf-ray']) signals.push('CF-Ray header');
    if (serverLower.includes('cloudflare')) signals.push('Server: cloudflare');
    if (nsList.some((n) => n.includes('cloudflare.com'))) signals.push('Cloudflare NS records');
    return {
      cdn: 'Cloudflare',
      hosting: serverLower.includes('cloudflare') ? 'Cloudflare Edge / Proxy' : 'Origin behind Cloudflare',
      server: server || 'cloudflare',
      confidence: signals.length >= 2 || extraHeaders['cf-ray'] ? 'High' : 'Medium',
      signals
    };
  }

  if (extraHeaders['x-vercel-id'] || serverLower === 'vercel' || nsList.some((n) => n.includes('vercel-dns.com'))) {
    if (extraHeaders['x-vercel-id']) signals.push('X-Vercel-Id header');
    if (serverLower === 'vercel') signals.push('Server: Vercel');
    if (nsList.some((n) => n.includes('vercel-dns.com'))) signals.push('Vercel DNS NS records');
    return {
      cdn: 'Vercel Edge Network',
      hosting: 'Vercel',
      server: server || 'Vercel',
      confidence: 'High',
      signals
    };
  }

  if (extraHeaders['x-nf-request-id'] || serverLower.includes('netlify') || nsList.some((n) => n.includes('netlify'))) {
    if (extraHeaders['x-nf-request-id']) signals.push('X-NF-Request-ID header');
    if (serverLower.includes('netlify')) signals.push('Server: Netlify');
    if (nsList.some((n) => n.includes('netlify'))) signals.push('Netlify NS records');
    return {
      cdn: 'Netlify Edge CDN',
      hosting: 'Netlify',
      server: server || 'Netlify',
      confidence: 'High',
      signals
    };
  }

  if (extraHeaders['x-amz-cf-id'] || viaLower.includes('cloudfront')) {
    if (extraHeaders['x-amz-cf-id']) signals.push('X-Amz-Cf-Id header');
    if (viaLower.includes('cloudfront')) signals.push('Via: CloudFront');
    return {
      cdn: 'AWS CloudFront',
      hosting: 'AWS',
      server: server || 'CloudFront',
      confidence: 'High',
      signals
    };
  }

  if (serverLower.includes('github.com') || aList.some((ip) => /^185\.199\.1(?:08|09|10|11)\./.test(ip))) {
    if (serverLower.includes('github.com')) signals.push('Server: GitHub.com');
    if (aList.some((ip) => /^185\.199\.1(?:08|09|10|11)\./.test(ip))) signals.push('GitHub Pages A records');
    return {
      cdn: 'Fastly (GitHub Pages)',
      hosting: 'GitHub Pages',
      server: server || 'GitHub.com',
      confidence: 'High',
      signals
    };
  }

  if (extraHeaders['x-served-by'] || viaLower.includes('fastly')) {
    signals.push(extraHeaders['x-served-by'] ? 'X-Served-By header' : 'Via: Fastly');
    return {
      cdn: 'Fastly',
      hosting: 'Origin behind Fastly',
      server: server || 'Fastly',
      confidence: 'Medium',
      signals
    };
  }

  if (serverLower.includes('nginx')) {
    return { cdn: 'None detected', hosting: 'Nginx origin', server, confidence: 'Medium', signals: [`Server: ${server}`] };
  }
  if (serverLower.includes('apache')) {
    return { cdn: 'None detected', hosting: 'Apache origin', server, confidence: 'Medium', signals: [`Server: ${server}`] };
  }
  if (serverLower.includes('litespeed')) {
    return { cdn: 'None detected', hosting: 'LiteSpeed origin', server, confidence: 'Medium', signals: [`Server: ${server}`] };
  }

  return {
    cdn: 'None detected',
    hosting: 'Custom / Undisclosed Origin',
    server: server || 'Not disclosed',
    confidence: 'Low',
    signals: server ? [`Server: ${server}`] : []
  };
}

function inspectExtraHttpChecks({ headers = {}, extraHeaders = {}, setCookies = [] }) {
  const server = String(extraHeaders.server || '').trim();
  const xPoweredBy = String(extraHeaders['x-powered-by'] || '').trim();
  const xAspNetVersion = String(extraHeaders['x-aspnet-version'] || '').trim();
  const xGenerator = String(extraHeaders['x-generator'] || '').trim();
  const versionedServer = Boolean(server && /\/\d+(?:\.\d+)*/.test(server));
  const disclosedHeaders = [];
  if (versionedServer) disclosedHeaders.push(`Server: ${server}`);
  if (xPoweredBy) disclosedHeaders.push(`X-Powered-By: ${xPoweredBy}`);
  if (xAspNetVersion) disclosedHeaders.push(`X-AspNet-Version: ${xAspNetVersion}`);
  if (xGenerator) disclosedHeaders.push(`X-Generator: ${xGenerator}`);

  const cookies = parseCookieFlags(setCookies);
  const hsts = parseHstsDetails(headers['strict-transport-security']);
  const allowOrigin = String(extraHeaders['access-control-allow-origin'] || '').trim();
  const allowCredentials = String(extraHeaders['access-control-allow-credentials'] || '').trim().toLowerCase() === 'true';
  const wildcardDetected = allowOrigin === '*';

  return {
    techStackLeakage: {
      server: server || null,
      xPoweredBy: xPoweredBy || null,
      xAspNetVersion: xAspNetVersion || null,
      xGenerator: xGenerator || null,
      versionedServer,
      disclosed: disclosedHeaders.length > 0,
      headers: disclosedHeaders
    },
    cookies,
    hsts,
    cors: {
      allowOrigin: allowOrigin || null,
      allowCredentials,
      wildcardDetected
    },
    cspReportOnly: String(extraHeaders['content-security-policy-report-only'] || '').trim() || null
  };
}

function extractResponseHeaderBundle(response) {
  const headers = Object.fromEntries(HEADER_KEYS.map((key) => [key, response.headers.get(key) || '']));
  const extraHeaders = Object.fromEntries(EXTRA_HEADER_KEYS.map((key) => [key, (response.headers.get(key) || '').slice(0, 512)]));
  const setCookies = readSetCookieHeaders(response.headers);
  return { headers, extraHeaders, setCookies };
}

async function fetchSiteHeaders(startUrl, originalHost) {
  let current = new URL(startUrl);
  const redirects = [];

  for (let count = 0; count <= MAX_REDIRECTS; count += 1) {
    const dns = await getDnsRecords(current.hostname.toLowerCase(), false);
    const startedAt = Date.now();
    const fetchOptions = {
      method: 'HEAD',
      redirect: 'manual',
      headers: { 'User-Agent': 'TesterScan-SafeAssessment/1.0' },
      signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS)
    };

    let response = await fetch(current, fetchOptions);
    if (response.status === 405 || response.status === 501) {
      await response.body?.cancel().catch(() => {});
      response = await fetch(current, {
        ...fetchOptions,
        method: 'GET',
        headers: { ...fetchOptions.headers, Range: `bytes=0-${MAX_BODY_BYTES - 1}` }
      });
      await response.body?.cancel().catch(() => {});
    } else {
      await response.body?.cancel().catch(() => {});
    }

    const durationMs = Date.now() - startedAt;
    const location = response.headers.get('location');
    if ([301, 302, 303, 307, 308].includes(response.status) && location) {
      let next;
      try {
        next = new URL(location, current);
      } catch {
        break;
      }
      if (
        !['http:', 'https:'].includes(next.protocol) ||
        next.username || next.password ||
        (next.protocol === 'https:' && next.port && next.port !== '443') ||
        (next.protocol === 'http:' && next.port && next.port !== '80') ||
        !isAllowedRedirectHost(next.hostname, originalHost)
      ) {
        const fromUrl = displayUrl(current.href);
        redirects.push({
          status: response.status,
          from: fromUrl,
          to: 'External redirect not followed',
          url: fromUrl,
          destination: 'External redirect not followed'
        });
        const { headers, extraHeaders, setCookies } = extractResponseHeaderBundle(response);
        return { status: response.status, statusText: response.statusText, finalUrl: fromUrl, headers, extraHeaders, setCookies, redirects, durationMs, ok: true, dns };
      }
      const fromUrl = displayUrl(current.href);
      const toUrl = displayUrl(next.href);
      redirects.push({
        status: response.status,
        from: fromUrl,
        to: toUrl,
        url: fromUrl,
        destination: toUrl
      });
      current = next;
      continue;
    }

    const { headers, extraHeaders, setCookies } = extractResponseHeaderBundle(response);
    return {
      status: response.status,
      statusText: response.statusText,
      finalUrl: displayUrl(current.href),
      headers,
      extraHeaders,
      setCookies,
      redirects,
      durationMs,
      ok: true,
      dns
    };
  }

  return { status: null, finalUrl: displayUrl(current.href), headers: {}, extraHeaders: {}, setCookies: [], redirects, durationMs: null, ok: false, error: 'Redirect limit reached.' };
}

function buildFindings({ httpsResult, httpResult, dns, extraChecks }) {
  const issues = [];
  const headers = httpsResult?.headers || {};
  const httpsAvailable = Boolean(httpsResult?.ok);
  const httpsCsp = headers['content-security-policy'] || '';
  const frameProtected = Boolean(headers['x-frame-options'] || /(?:^|;)\s*frame-ancestors\b/i.test(httpsCsp));

  const add = (id, title, severity, category, explanation, evidence, recommendation) => {
    issues.push({ id, title, severity, category, explanation, evidence, recommendation });
  };

  if (!httpsAvailable) {
    add(
      'https-unavailable', 'HTTPS connection could not be verified', 'High', 'Transport security',
      'The assessment could not establish a trusted HTTPS response from this hostname. This may be temporary or caused by the site configuration.',
      httpsResult?.error || 'No HTTPS response was received.',
      'Confirm the domain has a valid TLS certificate and that the HTTPS origin is reachable.'
    );
  } else if (!httpResult?.ok || !String(httpResult.finalUrl || '').startsWith('https://')) {
    add(
      'http-upgrade-missing', 'HTTP does not redirect to HTTPS', 'Medium', 'Transport security',
      'A request to the HTTP endpoint did not end on HTTPS, so visitors may reach an unencrypted version of the site.',
      httpResult?.status ? `HTTP returned ${httpResult.status} at ${httpResult.finalUrl}.` : 'No HTTP-to-HTTPS redirect was observed.',
      'Redirect all HTTP requests to the HTTPS origin and consider enabling HSTS after confirming HTTPS works.'
    );
  }

  if (httpsAvailable && !headers['strict-transport-security']) {
    add('hsts-missing', 'HSTS header not observed', 'Medium', 'Transport security',
      'The HTTPS response did not include Strict-Transport-Security. Browsers may still attempt an HTTP connection on a later visit.',
      'Strict-Transport-Security was absent from the HTTPS response.',
      'After verifying all subdomains support HTTPS, set a suitable Strict-Transport-Security policy.'
    );
  }
  if (httpsAvailable && !httpsCsp) {
    add('csp-missing', 'Content Security Policy not observed', 'Medium', 'Browser protections',
      'The HTTPS response did not include a Content-Security-Policy header. This check does not inspect inline page policies or application code.',
      'Content-Security-Policy was absent from the HTTPS response.',
      'Define a policy for the scripts, styles, images, and connections the site needs, then deploy it in report-only mode before enforcement.'
    );
  }
  if (httpsAvailable && !headers['x-content-type-options']) {
    add('content-type-options-missing', 'MIME sniffing protection not observed', 'Low', 'Browser protections',
      'The HTTPS response did not include X-Content-Type-Options.',
      'X-Content-Type-Options was absent from the HTTPS response.',
      'Set X-Content-Type-Options: nosniff and serve accurate Content-Type values.'
    );
  }
  if (httpsAvailable && !frameProtected) {
    add('frame-protection-missing', 'Clickjacking protection not observed', 'Low', 'Browser protections',
      'Neither X-Frame-Options nor a frame-ancestors directive in Content-Security-Policy was observed.',
      'X-Frame-Options was absent and no frame-ancestors directive was found in the observed Content-Security-Policy.',
      'Set a suitable frame-ancestors directive or X-Frame-Options if the site does not need to be embedded.'
    );
  }
  if (httpsAvailable && !headers['referrer-policy']) {
    add('referrer-policy-missing', 'Referrer Policy not observed', 'Low', 'Privacy',
      'The HTTPS response did not include a Referrer-Policy header.',
      'Referrer-Policy was absent from the HTTPS response.',
      'Choose a referrer policy appropriate for the site, such as strict-origin-when-cross-origin.'
    );
  }
  if (httpsAvailable && !headers['permissions-policy']) {
    add('permissions-policy-missing', 'Permissions Policy not observed', 'Informational', 'Privacy',
      'The HTTPS response did not include a Permissions-Policy header. This is an optional browser feature policy.',
      'Permissions-Policy was absent from the HTTPS response.',
      'If useful for your application, explicitly limit browser features such as camera, microphone, and geolocation.'
    );
  }
  if (!dns.caa?.length) {
    add('caa-missing', 'No CAA record observed', 'Informational', 'Domain and DNS',
      'No Certification Authority Authorization (CAA) record was returned by the DNS lookup.',
      'The CAA lookup returned no records.',
      'Consider publishing CAA records to identify which certificate authorities may issue certificates for the domain.'
    );
  }
  if (httpsAvailable && extraChecks?.hsts?.present && (!extraChecks.hsts.includeSubDomains || !extraChecks.hsts.hasMinMaxAge)) {
    const missingParts = [];
    if (!extraChecks.hsts.hasMinMaxAge) missingParts.push('max-age >= 31536000 (1 year)');
    if (!extraChecks.hsts.includeSubDomains) missingParts.push('includeSubDomains');
    add('hsts-incomplete', 'HSTS header is missing recommended hardening directives', 'Low', 'Transport security',
      'Strict-Transport-Security is present, but it does not yet include recommended duration or subdomain coverage.',
      `Observed Strict-Transport-Security: ${extraChecks.hsts.raw} (missing ${missingParts.join(' and ')}).`,
      'After verifying all subdomains support HTTPS, strengthen HSTS to max-age=31536000; includeSubDomains (and optionally preload).'
    );
  }
  if (httpsAvailable && extraChecks?.techStackLeakage?.disclosed) {
    add('tech-stack-leakage', 'Server or framework version disclosed in HTTP headers', 'Low', 'Information disclosure',
      'HTTP response headers reveal backend server or framework version details that assist passive fingerprinting.',
      extraChecks.techStackLeakage.headers.join(' | '),
      'Remove X-Powered-By / X-Generator headers and suppress detailed server version tokens in your web server or CDN.'
    );
  }
  if (httpsAvailable && extraChecks?.cookies?.insecureCount > 0) {
    const affected = extraChecks.cookies.items
      .filter((c) => c.missingFlags.length > 0)
      .map((c) => `${c.name} (missing ${c.missingFlags.join(', ')})`)
      .slice(0, 5);
    add('cookie-flags-incomplete', 'Response cookies missing recommended security flags', 'Low', 'Session security',
      'One or more Set-Cookie headers on the homepage lack Secure, HttpOnly, or SameSite attributes.',
      affected.join('; '),
      'Set Secure, HttpOnly, and SameSite=Lax (or Strict) on session and authentication cookies.'
    );
  }
  if (httpsAvailable && extraChecks?.cors?.wildcardDetected) {
    add(
      'wildcard-cors-detected',
      'Wildcard CORS header observed (Access-Control-Allow-Origin: *)',
      extraChecks.cors.allowCredentials ? 'Medium' : 'Low',
      'Browser protections',
      'The homepage responds with Access-Control-Allow-Origin: *, allowing any third-party web origin to read the response.',
      `Access-Control-Allow-Origin: *${extraChecks.cors.allowCredentials ? ' (with Access-Control-Allow-Credentials: true)' : ''}`,
      'Restrict Access-Control-Allow-Origin to trusted origins if this endpoint serves non-public or user-specific content.'
    );
  }

  const highCount = issues.filter((item) => item.severity === 'High' || item.severity === 'Critical').length;
  const mediumCount = issues.filter((item) => item.severity === 'Medium').length;
  const risk = highCount ? 'High' : mediumCount >= 2 ? 'Medium' : mediumCount === 1 ? 'Guarded' : 'Low';
  return { issues, risk };
}

export async function assessWebsite({ url: rawUrl, authorized }) {
  if (authorized !== true) throw new Error('Confirm that you own this website or are authorized to assess it.');
  const { host, inputProtocol } = validateTarget(rawUrl);
  const startedAt = Date.now();
  const dns = await getDnsRecords(host);

  const [httpsResult, httpResult] = await Promise.all([
    fetchSiteHeaders(`https://${host}/`, host).catch((error) => ({
      ok: false,
      status: null,
      headers: {},
      redirects: [],
      finalUrl: `https://${host}/`,
      error: error?.name === 'TimeoutError' ? 'The HTTPS request timed out.' : 'The HTTPS request failed or its certificate was not trusted.'
    })),
    fetchSiteHeaders(`http://${host}/`, host).catch((error) => ({
      ok: false,
      status: null,
      headers: {},
      redirects: [],
      finalUrl: `http://${host}/`,
      error: error?.name === 'TimeoutError' ? 'The HTTP request timed out.' : 'The HTTP request failed.'
    }))
  ]);

  const extraChecks = inspectExtraHttpChecks({
    headers: httpsResult.headers || {},
    extraHeaders: httpsResult.extraHeaders || {},
    setCookies: httpsResult.setCookies || []
  });
  const detectedInfrastructure = detectInfrastructure({
    dns,
    extraHeaders: httpsResult.extraHeaders || {}
  });
  const { issues, risk } = buildFindings({ httpsResult, httpResult, dns, extraChecks });
  const httpsAvailable = Boolean(httpsResult.ok);
  const headerValues = httpsResult.headers || {};
  return {
    id: crypto.randomUUID(),
    url: `${inputProtocol}//${host}/`,
    host,
    assessedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    risk,
    detectedInfrastructure,
    summary: { issueCount: issues.length, httpsAvailable },
    tls: {
      status: httpsAvailable ? 'verified' : 'unavailable',
      hstsPreloadReady: extraChecks.hsts.preloadReady,
      note: httpsAvailable
        ? 'A trusted HTTPS connection was established. Full certificate issuer/expiry and TLS audit details are available in TesterScan Max.'
        : 'A trusted HTTPS connection could not be established.'
    },
    http: {
      httpsAvailable,
      httpRedirectsToHttps: Boolean(httpResult.ok && String(httpResult.finalUrl || '').startsWith('https://')),
      status: httpsResult.status || null,
      statusText: httpsResult.statusText || '',
      finalUrl: httpsResult.finalUrl,
      responseTimeMs: httpsResult.durationMs ?? null,
      redirects: httpsResult.redirects || [],
      httpStatus: httpResult.status || null,
      httpFinalUrl: httpResult.finalUrl,
      httpRedirects: httpResult.redirects || [],
      headers: HEADER_KEYS.map((name) => ({ name, value: String(headerValues[name] || '').slice(0, 1024) })),
      extraHeaders: httpsResult.extraHeaders || {},
      extraChecks
    },
    dns,
    issues,
    scope: 'Read-only homepage HTTP headers and public DNS records. No crawling, port probing, payloads, or exploit tests were performed.'
  };
}

export async function handleAssessment(request, env, corsHeaders) {
  const parsed = await parseBoundedJson(request, 4_096, 'Assessment request is too large.');
  if (!parsed.ok) {
    return new Response(JSON.stringify({ success: false, error: parsed.error }), {
      status: parsed.status,
      headers: { ...corsHeaders, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    });
  }
  const body = parsed.body;

  // Enforce strict account login whenever D1 auth storage is bound.
  let authUser = null;
  if (env?.DB && typeof env.DB.prepare === 'function') {
    authUser = await getAuthenticatedUser(request, env).catch(() => null);
    if (!authUser?.id) {
      return new Response(JSON.stringify({
        success: false,
        authRequired: true,
        error: 'Sign in to your TesterScan account before running an assessment.'
      }), {
        status: 401,
        headers: { ...corsHeaders, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
      });
    }
  }

  const clientIp = request.headers.get('cf-connecting-ip') || 'unknown-ip';
  if (!hasRateLimitStore(env)) {
    return new Response(JSON.stringify({ success: false, error: 'Assessment service is not configured.' }), {
      status: 503,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });
  }
  const key = `assessment-limit:${clientIp}`;
  const allowed = await checkRateLimit(env, key, 5, 900);
  if (allowed === null) {
    return new Response(JSON.stringify({ success: false, error: 'Assessment rate-limit service is not configured.' }), {
      status: 503,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });
  }
  if (!allowed) {
    return new Response(JSON.stringify({ success: false, error: 'Assessment limit reached. Please wait 15 minutes before trying again.' }), {
      status: 429,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });
  }
  try {
    const assessment = await assessWebsite(body || {});
    await incrementDomainsScanned(env);
    let userScanStats = null;
    if (authUser?.id) {
      userScanStats = await saveUserAssessmentToDb(env, authUser.id, assessment);
    }
    return new Response(JSON.stringify({
      success: true,
      assessment,
      ...(userScanStats?.saved ? { savedToAccount: true, domainsScannedCount: userScanStats.domainsScannedCount } : {})
    }), {
      status: 200,
      headers: { ...corsHeaders, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'The assessment could not be completed.';
    const status = /Confirm that|Enter a valid|Only HTTP|cannot include|standard HTTP|public domain/i.test(message) ? 400 : 422;
    return new Response(JSON.stringify({ success: false, error: message }), {
      status,
      headers: { ...corsHeaders, 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }
    });
  }
}
