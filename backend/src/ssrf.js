const DNS_ENDPOINT = 'https://cloudflare-dns.com/dns-query';
export const MAX_REDIRECTS = 4;
export const REQUEST_TIMEOUT_MS = 8_000;
export const DNS_TYPES = { A: 1, NS: 2, CNAME: 5, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };

export function isIpLiteral(host) {
  return /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) || host.startsWith('[') || host.includes(':');
}

export function sanitizeHost(rawHost) {
  const cleaned = String(rawHost || '').trim().toLowerCase().replace(/\.$/, '');
  if (!cleaned || cleaned.length > 253 || !/^[a-z0-9.-]+$/.test(cleaned) || cleaned.startsWith('.') || cleaned.endsWith('.')) {
    return '';
  }
  return cleaned;
}

export function validateTarget(rawValue) {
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

export function isPublicIpv4(address) {
  const parts = String(address || '').split('.').map(Number);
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

export function isPublicIpv6(address) {
  const value = parseIpv6Address(address);
  if (value === null) return false;

  // Only Global Unicast (2000::/3) is eligible. Reject reserved protocol
  // assignments and transition/documentation ranges within that allocation.
  if ((value >> 125n) !== 1n) return false;
  const excludedPrefixes = [
    { network: parseIpv6Address('2001::'), bits: 23 },
    { network: parseIpv6Address('2001:db8::'), bits: 32 },
    { network: parseIpv6Address('2002::'), bits: 16 },
    { network: parseIpv6Address('3fff::'), bits: 20 }
  ];
  return !excludedPrefixes.some(({ network, bits }) =>
    network !== null && (value >> BigInt(128 - bits)) === (network >> BigInt(128 - bits))
  );
}

function parseIpv6Address(address) {
  const raw = String(address || '').trim().toLowerCase().replace(/^\[|\]$/g, '');
  if (!raw || raw.includes('.') || raw.includes('%')) return null;
  const halves = raw.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const groups = halves.length === 2
    ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill('0'), ...right]
    : left;
  if (groups.length !== 8 || groups.some((group) => !/^[0-9a-f]{1,4}$/.test(group))) return null;

  let value = 0n;
  for (const group of groups) value = (value << 16n) | BigInt(`0x${group}`);
  return value;
}

export function isPublicAddress(address) {
  return String(address || '').includes(':') ? isPublicIpv6(address) : isPublicIpv4(address);
}

export async function queryDns(host, type, signal) {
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

export async function getDnsRecords(host, includeDetails = true, timeoutMs = REQUEST_TIMEOUT_MS) {
  const signal = AbortSignal.timeout(Math.max(1, Math.min(timeoutMs, REQUEST_TIMEOUT_MS)));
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

export function isAllowedRedirectHost(host, originalHost) {
  const clean = String(host || '').toLowerCase().replace(/\.$/, '');
  const original = String(originalHost || '').toLowerCase().replace(/\.$/, '');
  return clean === original || clean === `www.${original}` || original === `www.${clean}`;
}

export function displayUrl(url) {
  const parsed = new URL(url);
  const safePath = parsed.pathname
    .replace(/\b(?:sk-(?:proj|admin|svcacct|ant-[A-Za-z0-9_-]+)|(?:sk|rk)_(?:live|test)_)[A-Za-z0-9_-]{16,}\b/g, '[REDACTED]')
    .replace(/\b(?:sb_secret_|github_pat_|gh[opusr]_)[A-Za-z0-9_-]{20,}\b/g, '[REDACTED]')
    .replace(/\b(?:xox[bpaors]-[A-Za-z0-9-]{16,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})\b/g, '[REDACTED]')
    .replace(/\b(?:re_[A-Za-z0-9_]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|whsec_[A-Za-z0-9]{20,})\b/g, '[REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g, '[REDACTED]');
  return `${parsed.origin}${safePath}`;
}

function validateUrlHop(parsed, { originalHost, allowedOrigin, requireHttps = false }) {
  if (!['http:', 'https:'].includes(parsed.protocol)) return 'Unsupported protocol';
  if (requireHttps && parsed.protocol !== 'https:') return 'Insecure downgrade rejected';
  if (parsed.username || parsed.password) return 'Credentials in URL rejected';
  if (
    (parsed.protocol === 'https:' && parsed.port && parsed.port !== '443') ||
    (parsed.protocol === 'http:' && parsed.port && parsed.port !== '80')
  ) {
    return 'Non-standard port rejected';
  }
  const host = parsed.hostname.toLowerCase().replace(/\.$/, '');
  if (isIpLiteral(host)) return 'IP literal rejected';
  if (allowedOrigin && parsed.origin !== allowedOrigin) return 'Cross-origin redirect not followed';
  if (!allowedOrigin && !isAllowedRedirectHost(host, originalHost)) return 'External redirect not followed';
  return '';
}

export async function readResponseTextBounded(response, maxBytes) {
  const contentLengthHeader = response.headers.get('content-length');
  if (contentLengthHeader) {
    const declaredLength = Number.parseInt(contentLengthHeader, 10);
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
      await response.body?.cancel().catch(() => {});
      return { ok: false, reason: 'oversized', bytes: declaredLength };
    }
  }

  if (!response.body) {
    return { ok: true, text: '', bytes: 0 };
  }

  const reader = response.body.getReader();
  const chunks = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || !value.byteLength) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, reason: 'oversized', bytes: totalBytes };
      }
      chunks.push(value);
    }
  } catch (error) {
    await reader.cancel().catch(() => {});
    const wrapped = error instanceof Error ? error : new Error('Response stream could not be read.');
    wrapped.bytesRead = totalBytes;
    throw wrapped;
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  const text = new TextDecoder('utf-8', { fatal: false }).decode(combined);
  return { ok: true, text, bytes: totalBytes };
}

/**
 * Safely fetches a text document (HTML or JS bundle) with strict SSRF protection:
 * re-resolves DNS before every hop, blocks private/reserved IPs, validates redirects,
 * restricts origins when configured, and enforces streaming byte and timeout limits.
 */
export async function safeFetchDocument(startUrl, {
  originalHost,
  allowedOrigin = '',
  maxRedirects = MAX_REDIRECTS,
  timeoutMs = REQUEST_TIMEOUT_MS,
  maxBytes = 512 * 1024,
  accept = '*/*'
} = {}) {
  let current = new URL(startUrl);
  const deadline = Date.now() + timeoutMs;
  const hopError = validateUrlHop(current, { originalHost, allowedOrigin });
  if (hopError) {
    return { ok: false, status: null, finalUrl: current.href, reason: 'blocked_origin', error: hopError };
  }

  for (let count = 0; count <= maxRedirects; count += 1) {
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) {
      return { ok: false, status: null, finalUrl: displayUrl(current.href), reason: 'timeout', error: 'Request timed out.' };
    }
    const cleanHost = current.hostname.toLowerCase().replace(/\.$/, '');
    await getDnsRecords(cleanHost, false, remainingMs);

    const fetchTimeoutMs = deadline - Date.now();
    if (fetchTimeoutMs <= 0) {
      return { ok: false, status: null, finalUrl: displayUrl(current.href), reason: 'timeout', error: 'Request timed out.' };
    }

    const response = await fetch(current, {
      method: 'GET',
      redirect: 'manual',
      headers: {
        'User-Agent': 'TesterScan-SafeAssessment/1.0',
        Accept: accept
      },
      signal: AbortSignal.timeout(fetchTimeoutMs)
    });

    const location = response.headers.get('location');
    if ([301, 302, 303, 307, 308].includes(response.status) && location) {
      await response.body?.cancel().catch(() => {});
      let next;
      try {
        next = new URL(location, current);
      } catch {
        return { ok: false, status: response.status, finalUrl: displayUrl(current.href), reason: 'invalid_redirect', error: 'Invalid redirect destination.' };
      }
      const nextError = validateUrlHop(next, {
        originalHost,
        allowedOrigin,
        requireHttps: current.protocol === 'https:'
      });
      if (nextError) {
        return { ok: false, status: response.status, finalUrl: displayUrl(current.href), reason: 'redirect_blocked', error: nextError };
      }
      current = next;
      continue;
    }

    if (!response.ok) {
      await response.body?.cancel().catch(() => {});
      return {
        ok: false,
        status: response.status,
        finalUrl: current.href,
        origin: current.origin,
        reason: 'http_error',
        error: `HTTP ${response.status}`
      };
    }

    const bodyResult = await readResponseTextBounded(response, maxBytes);
    if (!bodyResult.ok) {
      return {
        ok: false,
        status: response.status,
        finalUrl: current.href,
        origin: current.origin,
        reason: bodyResult.reason,
        bytes: bodyResult.bytes,
        error: `Asset exceeds ${Math.round(maxBytes / 1024)} KB limit.`
      };
    }

    return {
      ok: true,
      status: response.status,
      contentType: response.headers.get('content-type') || '',
      finalUrl: current.href,
      origin: current.origin,
      text: bodyResult.text,
      bytes: bodyResult.bytes
    };
  }

  return { ok: false, status: null, finalUrl: displayUrl(current.href), reason: 'redirect_limit', error: 'Redirect limit reached.' };
}
