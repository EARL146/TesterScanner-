const DNS_ENDPOINT = 'https://cloudflare-dns.com/dns-query';
const MAX_REDIRECTS = 4;
const REQUEST_TIMEOUT_MS = 8_000;
const MAX_BODY_BYTES = 2_048;
const DNS_TYPES = { A: 1, NS: 2, MX: 15, AAAA: 28, CAA: 257 };

const HEADER_KEYS = [
  'strict-transport-security',
  'content-security-policy',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy'
];

function isIpLiteral(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.startsWith('[') || host.includes(':');
}

function validateTarget(rawValue) {
  const raw = String(rawValue || '').trim();
  if (!raw || raw.length > 500) throw new Error('Enter a valid public website address.');

  let url;
  try {
    url = new URL(/^[a-z][a-z\d+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`);
  } catch {
    throw new Error('Enter a valid public website address.');
  }

  if (!['http:', 'https:'].includes(url.protocol)) {
    throw new Error('Only HTTP and HTTPS websites can be assessed.');
  }
  if (url.username || url.password) throw new Error('Website addresses cannot include a username or password.');
  if (
    (url.protocol === 'https:' && url.port && url.port !== '443') ||
    (url.protocol === 'http:' && url.port && url.port !== '80')
  ) {
    throw new Error('For safety, assessments support the standard HTTP and HTTPS ports only.');
  }

  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const reservedSuffixes = ['localhost', 'local', 'internal', 'lan', 'home', 'test', 'invalid', 'example', 'onion'];
  if (
    isIpLiteral(host) ||
    !host.includes('.') ||
    host.length > 253 ||
    reservedSuffixes.some((suffix) => host === suffix || host.endsWith(`.${suffix}`)) ||
    host.split('.').some((label) => !/^(?!-)[a-z\d-]{1,63}(?<!-)$/.test(label))
  ) {
    throw new Error('Enter a public domain name. Local hosts and IP addresses are not supported.');
  }

  return { host, inputProtocol: url.protocol };
}

function isPublicIpv4(address) {
  const parts = address.split('.').map(Number);
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) return false;
  const [a, b, c] = parts;
  if (
    a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) ||
    (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 168 || (b === 0 && (c === 0 || c === 2)) || (b === 88 && c === 99))) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113)
  ) return false;
  return true;
}

function isPublicIpv6(address) {
  const value = String(address).toLowerCase();
  // Public global unicast addresses use the 2000::/3 allocation. Reject well-known
  // documentation, benchmarking, Teredo (2001::/32), transition and unique-local blocks conservatively.
  return /^[23][0-9a-f]{0,3}:/i.test(value) &&
    !/^2001::/i.test(value) &&
    !/^2001:(?:0?db8|0?0?2|0?0?10|0?000):/i.test(value) &&
    !/^2002:/i.test(value);
}

function isPublicAddress(address) {
  return address.includes(':') ? isPublicIpv6(address) : isPublicIpv4(address);
}

async function queryDns(host, type, signal) {
  const endpoint = new URL(DNS_ENDPOINT);
  endpoint.searchParams.set('name', host);
  endpoint.searchParams.set('type', type);
  const response = await fetch(endpoint, {
    headers: { Accept: 'application/dns-json' },
    signal
  });
  if (!response.ok) throw new Error('The DNS lookup service did not respond. Please try again.');
  const data = await response.json();
  return (Array.isArray(data.Answer) ? data.Answer : [])
    .filter((record) => record.type === DNS_TYPES[type])
    .map((record) => String(record.data || '').trim().slice(0, 512))
    .filter(Boolean)
    .slice(0, 8);
}

async function getDnsRecords(host, includeDetails = true) {
  const signal = AbortSignal.timeout(REQUEST_TIMEOUT_MS);
  const [a, aaaa] = await Promise.all([
    queryDns(host, 'A', signal),
    queryDns(host, 'AAAA', signal)
  ]);
  const addresses = [...a, ...aaaa];
  if (!addresses.length) throw new Error('This domain does not currently resolve to a public address.');
  if (addresses.some((address) => !isPublicAddress(address))) {
    throw new Error('This domain resolves to a non-public address and cannot be assessed.');
  }
  if (!includeDetails) return { a, aaaa, ns: [], mx: [], caa: [] };

  const optionalTypes = ['NS', 'MX', 'CAA'];
  const optional = await Promise.all(optionalTypes.map(async (type) => {
    try {
      return [type, await queryDns(host, type, signal)];
    } catch {
      return [type, []];
    }
  }));
  return {
    a,
    aaaa,
    ns: optional.find(([type]) => type === 'NS')?.[1] || [],
    mx: optional.find(([type]) => type === 'MX')?.[1] || [],
    caa: optional.find(([type]) => type === 'CAA')?.[1] || []
  };
}

function isAllowedRedirectHost(host, originalHost) {
  const clean = host.toLowerCase().replace(/\.$/, '');
  const original = originalHost.toLowerCase();
  return clean === original || clean === `www.${original}` || original === `www.${clean}`;
}

function displayUrl(url) {
  const parsed = new URL(url);
  return `${parsed.origin}${parsed.pathname}`;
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
        redirects.push({ status: response.status, url: displayUrl(current.href), destination: 'External redirect not followed' });
        const headers = Object.fromEntries(HEADER_KEYS.map((key) => [key, response.headers.get(key) || '']));
        return { status: response.status, statusText: response.statusText, finalUrl: displayUrl(current.href), headers, redirects, durationMs, ok: true, dns };
      }
      redirects.push({ status: response.status, url: displayUrl(current.href), destination: displayUrl(next.href) });
      current = next;
      continue;
    }

    const headers = Object.fromEntries(HEADER_KEYS.map((key) => [key, response.headers.get(key) || '']));
    return {
      status: response.status,
      statusText: response.statusText,
      finalUrl: displayUrl(current.href),
      headers,
      redirects,
      durationMs,
      ok: true,
      dns
    };
  }

  return { status: null, finalUrl: displayUrl(current.href), headers: {}, redirects, durationMs: null, ok: false, error: 'Redirect limit reached.' };
}

function buildFindings({ httpsResult, httpResult, dns }) {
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

  const { issues, risk } = buildFindings({ httpsResult, httpResult, dns });
  const httpsAvailable = Boolean(httpsResult.ok);
  const headerValues = httpsResult.headers || {};
  return {
    id: crypto.randomUUID(),
    url: `${inputProtocol}//${host}/`,
    host,
    assessedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    risk,
    summary: { issueCount: issues.length, httpsAvailable },
    tls: {
      status: httpsAvailable ? 'verified' : 'unavailable',
      note: httpsAvailable
        ? 'A trusted HTTPS connection was established. This safe HTTP probe does not expose certificate expiry, cipher, or negotiated protocol details.'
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
      headers: HEADER_KEYS.map((name) => ({ name, value: String(headerValues[name] || '').slice(0, 1024) }))
    },
    dns,
    issues,
    scope: 'Read-only homepage HTTP headers and public DNS records. No crawling, port probing, payloads, or exploit tests were performed.'
  };
}

export async function handleAssessment(request, env, corsHeaders) {
  let body;
  try {
    const rawBody = await request.text();
    if (rawBody.length > 4_096) {
      return new Response(JSON.stringify({ success: false, error: 'Assessment request is too large.' }), {
        status: 413,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' }
      });
    }
    body = JSON.parse(rawBody);
  } catch {
    return new Response(JSON.stringify({ success: false, error: 'Invalid JSON body.' }), {
      status: 400,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });
  }

  const clientIp = request.headers.get('cf-connecting-ip') || 'unknown-ip';
  const kv = env.SCAN_LIMITS;
  if (!kv) {
    return new Response(JSON.stringify({ success: false, error: 'Assessment service is not configured.' }), {
      status: 503,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });
  }
  const key = `assessment-limit:${clientIp}`;
  const count = Number.parseInt((await kv.get(key)) || '0', 10) || 0;
  if (count >= 5) {
    return new Response(JSON.stringify({ success: false, error: 'Assessment limit reached. Please wait 15 minutes before trying again.' }), {
      status: 429,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' }
    });
  }
  await kv.put(key, String(count + 1), { expirationTtl: 900 });

  try {
    const assessment = await assessWebsite(body || {});
    return new Response(JSON.stringify({ success: true, assessment }), {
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
