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
