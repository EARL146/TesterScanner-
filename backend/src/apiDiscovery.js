const IGNORED_HOST_EXACT = new Set([
  'www.w3.org',
  'w3.org',
  'schema.org',
  'www.schema.org',
  'json-schema.org',
  'purl.org',
  'schemas.openxmlformats.org',
  'reactjs.org',
  'react.dev',
  'vuejs.org',
  'nextjs.org',
  'vitejs.dev',
  'developer.mozilla.org',
  'opensource.org',
  'creativecommons.org',
  'fonts.googleapis.com',
  'fonts.gstatic.com',
  'cdnjs.cloudflare.com',
  'unpkg.com',
  'cdn.jsdelivr.net',
  'example.com',
  'example.org',
  'localhost'
]);

const IGNORED_PATH_PREFIXES = [
  '/assets/',
  '/static/',
  '/images/',
  '/img/',
  '/fonts/',
  '/icons/',
  '/@vite/',
  '/@react-refresh',
  '/node_modules/'
];

const IGNORED_EXTENSIONS = /\.(?:png|jpe?g|gif|webp|svg|ico|css|woff2?|ttf|eot|map|mp4|webm|mp3|pdf)$/i;

const MIME_LIKE = /^(?:application|text|image|audio|video|font|multipart)\//i;

export function buildLineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

export function getLineFromIndex(lineStarts, index) {
  let low = 0;
  let high = lineStarts.length - 1;
  while (low <= high) {
    const mid = (low + high) >> 1;
    if (lineStarts[mid] <= index) {
      low = mid + 1;
    } else {
      high = mid - 1;
    }
  }
  return high + 1;
}

function normalizeTemplateTarget(raw) {
  return String(raw || '')
    .trim()
    .replace(/\$\{([^}]{1,48})\}/g, (_, expr) => {
      const cleaned = expr.replace(/[^a-zA-Z0-9_$.]/g, '').split('.').pop() || 'param';
      return `{${cleaned}}`;
    });
}

function redactCredentialPatterns(value) {
  return String(value || '')
    .replace(/\b(?:sk-(?:proj|admin|svcacct|ant-[A-Za-z0-9_-]+)|(?:sk|rk)_live_|(?:sk|rk)_test_)[A-Za-z0-9_-]{16,}\b/g, '[REDACTED]')
    .replace(/\b(?:sb_secret_|github_pat_|gh[opusr]_)[A-Za-z0-9_-]{20,}\b/g, '[REDACTED]')
    .replace(/\b(?:xox[bpaors]-[A-Za-z0-9-]{16,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,})\b/g, '[REDACTED]')
    .replace(/\b(?:re_[A-Za-z0-9_]{20,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|whsec_[A-Za-z0-9]{20,})\b/g, '[REDACTED]')
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b/g, '[REDACTED]')
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]{20,}=*/gi, 'Bearer [REDACTED]');
}

function sanitizeUrlReference(raw) {
  let value = String(raw || '').trim().split('#', 1)[0];
  if (!value) return '';

  const queryIndex = value.indexOf('?');
  if (queryIndex >= 0) {
    const path = value.slice(0, queryIndex);
    const safePairs = value.slice(queryIndex + 1).split('&').filter(Boolean).map((pair) => {
      const separator = pair.indexOf('=');
      const key = separator < 0 ? pair : pair.slice(0, separator);
      if (!key || key.length > 100 || /(?:sk_live_|sk_test_|rk_live_|ghp_|github_pat_|xox[bpaors]-|AIza|eyJ[A-Za-z0-9_-]{8,})/i.test(key)) {
        return '[REDACTED]';
      }
      return `${key}=[REDACTED]`;
    });
    value = `${path}?${safePairs.join('&')}`;
  }
  if (/^(?:https?|wss?):\/\//i.test(value)) {
    try {
      const parsed = new URL(value.replace(/\{[^}]+\}/g, 'placeholder'));
      return redactCredentialPatterns(`${parsed.origin}${parsed.pathname}${parsed.search}`);
    } catch {
      return '';
    }
  }
  return redactCredentialPatterns(value);
}

function isIgnoredUrlOrPath(candidate, { fromHttpCall = false, fromConfig = false } = {}) {
  if (!candidate || candidate.length < 2 || candidate.length > 350) return true;
  if (MIME_LIKE.test(candidate)) return true;
  if (candidate.startsWith('data:') || candidate.startsWith('blob:') || candidate.startsWith('mailto:') || candidate.startsWith('javascript:')) {
    return true;
  }

  if (candidate.startsWith('/')) {
    const lower = candidate.toLowerCase();
    if (IGNORED_PATH_PREFIXES.some((prefix) => lower.startsWith(prefix))) return true;
    const withoutQuery = lower.split('?')[0].split('#')[0];
    if (IGNORED_EXTENSIONS.test(withoutQuery)) return true;
    if (!fromHttpCall && !fromConfig && !/^\/(?:api|v[1-9]\d*|graphql|gql|trpc|rest|rpc|auth|oauth|webhooks?)(?:\/|$|\?)/i.test(withoutQuery)) {
      return true;
    }
    return false;
  }

  if (/^(?:https?|wss?):\/\//i.test(candidate)) {
    try {
      const normalized = candidate.replace(/\{[^}]+\}/g, 'placeholder');
      const parsed = new URL(normalized);
      const host = parsed.hostname.toLowerCase();
      if (!fromHttpCall && !fromConfig && IGNORED_HOST_EXACT.has(host)) return true;
      if (IGNORED_EXTENSIONS.test(parsed.pathname) && !fromHttpCall) return true;
      if (parsed.pathname.includes('/@vite')) return true;
      return false;
    } catch {
      return true;
    }
  }

  return !fromHttpCall && !fromConfig;
}

function classifyEndpointCategory(fullOrPath, configVariable = '') {
  const lower = String(fullOrPath || '').toLowerCase();
  const varLower = String(configVariable || '').toLowerCase();
  if (/^wss?:\/\//.test(lower) || varLower.includes('ws')) return 'WebSocket';
  if (lower.includes('/graphql') || lower.includes('/gql') || varLower.includes('graphql')) return 'GraphQL';
  if (lower.includes('.supabase.co') || varLower.includes('supabase')) return 'Supabase';
  if (
    lower.includes('firebaseio.com') ||
    lower.includes('firebaseapp.com') ||
    lower.includes('firestore.googleapis.com') ||
    lower.includes('identitytoolkit.googleapis.com') ||
    varLower.includes('firebase')
  ) {
    return 'Firebase';
  }
  return 'REST / Backend API';
}

function splitUrlParts(rawCandidate, fallbackBase = '') {
  const cleaned = normalizeTemplateTarget(rawCandidate).replace(/\\+$/, '');

  // Handle template strings like "{API_BASE}/api/users"
  const interpolatedBaseMatch = /^(\{[a-zA-Z0-9_$]+\})(\/[^\s]*)$/.exec(cleaned);
  if (interpolatedBaseMatch) {
    return {
      baseUrl: fallbackBase || interpolatedBaseMatch[1],
      path: interpolatedBaseMatch[2],
      fullUrl: fallbackBase ? `${fallbackBase.replace(/\/$/, '')}${interpolatedBaseMatch[2]}` : cleaned
    };
  }

  if (/^(?:https?|wss?):\/\//i.test(cleaned)) {
    try {
      const safeForParse = cleaned.replace(/\{[^}]+\}/g, 'PARAM');
      const parsed = new URL(safeForParse);
      const baseUrl = parsed.origin;
      const rest = `${parsed.pathname}${parsed.search}` || '/';
      return {
        baseUrl,
        path: rest,
        fullUrl: cleaned
      };
    } catch {
      return {
        baseUrl: cleaned,
        path: '/',
        fullUrl: cleaned
      };
    }
  }

  if (cleaned.startsWith('/')) {
    return {
      baseUrl: fallbackBase || '(same-origin)',
      path: cleaned,
      fullUrl: fallbackBase && fallbackBase.startsWith('http') ? `${fallbackBase.replace(/\/$/, '')}${cleaned}` : cleaned
    };
  }

  return {
    baseUrl: fallbackBase || '(relative)',
    path: cleaned,
    fullUrl: cleaned
  };
}

function extractMethodFromOptions(optionsText = '') {
  const match = /\bmethod\s*:\s*['"`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)['"`]/i.exec(optionsText);
  return match ? match[1].toUpperCase() : null;
}

const CONFIDENCE_RANK = { High: 3, Medium: 2, Low: 1 };

/**
 * Passively discovers API base URLs, endpoints, configuration variables,
 * GraphQL, Supabase, Firebase, and WebSocket references in static JS/HTML.
 */
export function discoverApiEndpointsInText(content, sourceFile = 'bundle.js', options = {}) {
  const text = String(content || '');
  if (!text) return { apiBases: [], endpoints: [] };

  const lineStarts = options.lineStarts || buildLineIndex(text);
  const baseMap = new Map();
  const endpointMap = new Map();
  let primaryDetectedBase = '';

  const addBase = ({ baseUrl, configVariable = '', category, confidence = 'Medium', index = 0 }) => {
    let cleaned = String(baseUrl || '').trim().replace(/\/+$/, '');
    try {
      cleaned = new URL(cleaned.replace(/\{[^}]+\}/g, 'placeholder')).origin;
    } catch {
      return;
    }
    if (!cleaned || cleaned.length > 260) return;
    if (!/^(?:https?|wss?):\/\//i.test(cleaned)) return;
    if (isIgnoredUrlOrPath(cleaned, { fromConfig: Boolean(configVariable) })) return;

    if (!primaryDetectedBase && /^https?:\/\//i.test(cleaned) && !cleaned.includes('supabase.co') && !cleaned.includes('firebase')) {
      primaryDetectedBase = cleaned;
    }

    const key = `${cleaned}|${sourceFile}|${configVariable}`;
    const existing = baseMap.get(key);
    const line = getLineFromIndex(lineStarts, index);
    if (!existing || CONFIDENCE_RANK[confidence] > CONFIDENCE_RANK[existing.confidence]) {
      baseMap.set(key, {
        baseUrl: cleaned,
        sourceFile,
        configVariable: configVariable || null,
        category: category || classifyEndpointCategory(cleaned, configVariable),
        confidence,
        classification: 'informational',
        severity: 'Informational',
        line,
        offset: index
      });
    }
  };

  const addEndpoint = ({
    rawTarget,
    method = null,
    configVariable = '',
    category = '',
    confidence = 'Medium',
    index = 0,
    fromHttpCall = false,
    fromConfig = false
  }) => {
    const normalizedTarget = sanitizeUrlReference(normalizeTemplateTarget(rawTarget));
    if (isIgnoredUrlOrPath(normalizedTarget, { fromHttpCall, fromConfig })) return;

    const parts = splitUrlParts(normalizedTarget, fromHttpCall ? primaryDetectedBase : '');
    const resolvedCategory = category || classifyEndpointCategory(parts.fullUrl, configVariable);

    if (/^(?:https?|wss?):\/\//i.test(parts.baseUrl) && parts.baseUrl !== '(same-origin)') {
      addBase({
        baseUrl: parts.baseUrl,
        configVariable,
        category: resolvedCategory,
        confidence,
        index
      });
    }

    const dedupeKey = `${method || ''}|${parts.baseUrl}|${parts.path}|${sourceFile}`;
    const existing = endpointMap.get(dedupeKey);
    const line = getLineFromIndex(lineStarts, index);
    if (
      !existing ||
      CONFIDENCE_RANK[confidence] > CONFIDENCE_RANK[existing.confidence] ||
      (!existing.configVariable && configVariable)
    ) {
      endpointMap.set(dedupeKey, {
        method: method ? method.toUpperCase() : null,
        baseUrl: parts.baseUrl,
        path: parts.path,
        fullUrl: parts.fullUrl,
        sourceFile,
        configVariable: configVariable || existing?.configVariable || null,
        category: resolvedCategory,
        confidence,
        classification: 'informational',
        severity: 'Informational',
        line,
        offset: index
      });
    }
  };

  // 1. Frontend environment & config variables (VITE_*, NEXT_PUBLIC_*, REACT_APP_*, API_BASE_URL, etc.)
  const envConfigRegex = /\b((?:VITE|NEXT_PUBLIC|REACT_APP|PUBLIC|NUXT_PUBLIC|ASTRO_PUBLIC)_[A-Z0-9_]{2,64}|API_BASE_URL|API_URL|BACKEND_URL|SERVER_URL|GRAPHQL_URL|GRAPHQL_ENDPOINT|BASE_URL|ENDPOINT_URL|WS_URL|WEBSOCKET_URL|SUPABASE_URL|baseURL)\b\s*[:=]\s*(['"`])([^'"`\n\r\\]{2,260})\2/g;
  for (const match of text.matchAll(envConfigRegex)) {
    const varName = match[1];
    const value = match[3].trim();
    const looksLikeUrlOrRoute = /^(?:https?:\/\/|wss?:\/\/|\/(?:api|v\d+|graphql|trpc|rest|rpc|auth))/i.test(value);
    const varLooksApi = /(?:API|BASE|BACKEND|SERVER|ENDPOINT|GRAPHQL|SUPABASE|FIREBASE|URL|URI|WS)/i.test(varName);
    if (!looksLikeUrlOrRoute || !varLooksApi) continue;

    if (/^(?:https?|wss?):\/\//i.test(value)) {
      const parts = splitUrlParts(value);
      addBase({
        baseUrl: parts.baseUrl,
        configVariable: varName,
        confidence: 'High',
        index: match.index
      });
      if (parts.path && parts.path !== '/') {
        addEndpoint({
          rawTarget: value,
          configVariable: varName,
          confidence: 'High',
          index: match.index,
          fromConfig: true
        });
      }
    } else if (value.startsWith('/')) {
      addEndpoint({
        rawTarget: value,
        configVariable: varName,
        confidence: 'High',
        index: match.index,
        fromConfig: true
      });
    }
  }

  // 2. axios.create({ baseURL: '...' })
  const axiosCreateRegex = /\baxios\.create\s*\(\s*\{[^}]{0,300}?\bbaseURL\s*:\s*(['"`])([^'"`\n\r\\]{2,260})\1/g;
  for (const match of text.matchAll(axiosCreateRegex)) {
    addBase({
      baseUrl: match[2],
      configVariable: 'axios.create.baseURL',
      confidence: 'High',
      index: match.index
    });
  }

  // 3. fetch(urlOrTemplate, options?)
  const fetchRegex = /\bfetch\s*\(\s*(['"`])([^'"`\n\r\\]{1,280})\1(?:\s*,\s*\{([^}]{0,500})\})?/g;
  for (const match of text.matchAll(fetchRegex)) {
    const rawTarget = match[2];
    const optionsBlock = match[3] || '';
    const explicitMethod = extractMethodFromOptions(optionsBlock);
    const hasSecondArgWithoutObject = !optionsBlock && /,\s*[^)\s]/.test(text.slice(match.index + match[0].length, match.index + match[0].length + 24));
    const method = explicitMethod || (hasSecondArgWithoutObject ? null : 'GET');
    addEndpoint({
      rawTarget,
      method,
      confidence: 'High',
      index: match.index,
      fromHttpCall: true
    });
  }

  // 4. axios.<method>(url)
  const axiosMethodRegex = /\baxios\.(get|post|put|patch|delete|head|options)\s*(?:<[^>\n]{1,60}>)?\s*\(\s*(['"`])([^'"`\n\r\\]{1,280})\2/gi;
  for (const match of text.matchAll(axiosMethodRegex)) {
    addEndpoint({
      rawTarget: match[3],
      method: match[1].toUpperCase(),
      confidence: 'High',
      index: match.index,
      fromHttpCall: true
    });
  }

  // 5. axios({ method: 'POST', url: '...' }) or { url: '...', method: 'POST' }
  const axiosObjRegex = /\baxios\s*\(\s*\{([^}]{4,500})\}\s*\)/g;
  for (const match of text.matchAll(axiosObjRegex)) {
    const block = match[1];
    const urlMatch = /\burl\s*:\s*(['"`])([^'"`\n\r\\]{1,280})\1/.exec(block);
    if (!urlMatch) continue;
    const method = extractMethodFromOptions(block) || 'GET';
    addEndpoint({
      rawTarget: urlMatch[2],
      method,
      confidence: 'High',
      index: match.index,
      fromHttpCall: true
    });
  }

  // 6. XMLHttpRequest .open('METHOD', 'url')
  const xhrRegex = /\.open\s*\(\s*(['"`])(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\1\s*,\s*(['"`])([^'"`\n\r\\]{1,280})\3/gi;
  for (const match of text.matchAll(xhrRegex)) {
    addEndpoint({
      rawTarget: match[4],
      method: match[2].toUpperCase(),
      confidence: 'High',
      index: match.index,
      fromHttpCall: true
    });
  }

  // 7. Supabase project URLs
  const supabaseRegex = /https:\/\/[a-z0-9-]{6,64}\.supabase\.co(?:\/[^\s'"`<>()\\]{0,200})?/gi;
  for (const match of text.matchAll(supabaseRegex)) {
    addEndpoint({
      rawTarget: match[0],
      category: 'Supabase',
      confidence: 'High',
      index: match.index,
      fromConfig: true
    });
  }

  // 8. Firebase endpoints
  const firebaseRegex = /https:\/\/(?:[a-z0-9-]+\.(?:firebaseio\.com|firebaseapp\.com)|(?:firestore|identitytoolkit|securetoken)\.googleapis\.com)(?:\/[^\s'"`<>()\\]{0,200})?/gi;
  for (const match of text.matchAll(firebaseRegex)) {
    addEndpoint({
      rawTarget: match[0],
      category: 'Firebase',
      confidence: 'High',
      index: match.index,
      fromConfig: true
    });
  }

  // 9. WebSocket endpoints (wss:// or non-HMR ws://)
  const wsRegex = /\bwss?:\/\/[a-z0-9.-]+(?::\d+)?(?:\/[^\s'"`<>()\\]{0,200})?/gi;
  for (const match of text.matchAll(wsRegex)) {
    const wsUrl = match[0];
    if (/^ws:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?(?:\/|\?|$)/i.test(wsUrl)) continue;
    addEndpoint({
      rawTarget: wsUrl,
      category: 'WebSocket',
      confidence: 'High',
      index: match.index,
      fromConfig: true
    });
  }

  // 10. GraphQL endpoints (full URL or quoted path)
  const graphqlUrlRegex = /https?:\/\/[a-z0-9.-]+(?::\d+)?(?:\/[^\s'"`<>()\\]{0,120})?\/graphql\b[^\s'"`<>()\\]{0,80}/gi;
  for (const match of text.matchAll(graphqlUrlRegex)) {
    addEndpoint({
      rawTarget: match[0],
      category: 'GraphQL',
      confidence: 'High',
      index: match.index,
      fromConfig: true
    });
  }
  const graphqlPathRegex = /(['"`])(\/(?:api\/)?graphql\b[^'"`\n\r\\]{0,120})\1/gi;
  for (const match of text.matchAll(graphqlPathRegex)) {
    addEndpoint({
      rawTarget: match[2],
      category: 'GraphQL',
      confidence: 'Medium',
      index: match.index,
      fromConfig: true
    });
  }

  // 11. Explicit REST / backend service URLs
  const restUrlRegex = /https?:\/\/(?:(?:api|backend|gateway|service|graphql|auth)\.[a-z0-9.-]+(?::\d+)?(?:\/[^\s'"`<>()\\]{0,200})?|[a-z0-9.-]+(?::\d+)?\/(?:api|v[1-9]\d*|graphql|trpc|rest|rpc|webhooks?)(?:\/[^\s'"`<>()\\]{0,180})?)/gi;
  for (const match of text.matchAll(restUrlRegex)) {
    addEndpoint({
      rawTarget: match[0],
      confidence: 'Medium',
      index: match.index,
      fromConfig: false
    });
  }

  // 12. Standalone quoted relative API routes (e.g. '/api/users', '/v1/orders')
  const relRouteRegex = /(['"`])(\/(?:api|v[1-9]\d*|trpc|rest|rpc|auth|oauth|webhooks?)(?:\/[A-Za-z0-9._~:@!$&'()*+,;=%{}-]{1,160})?)\1/g;
  for (const match of text.matchAll(relRouteRegex)) {
    addEndpoint({
      rawTarget: match[2],
      confidence: 'Medium',
      index: match.index,
      fromConfig: false
    });
  }

  return {
    apiBases: [...baseMap.values()],
    endpoints: [...endpointMap.values()]
  };
}

/**
 * Merges and caps discovered API bases and endpoints across all inspected JS/HTML assets.
 */
export function buildApiInventory(perFileResults = []) {
  const baseMap = new Map();
  const endpointMap = new Map();

  for (const result of perFileResults) {
    for (const base of result.apiBases || []) {
      const key = `${base.baseUrl}|${base.sourceFile}`;
      if (!baseMap.has(key)) baseMap.set(key, base);
    }
    for (const ep of result.endpoints || []) {
      const key = `${ep.method || ''}|${ep.baseUrl}|${ep.path}|${ep.sourceFile}`;
      const existing = endpointMap.get(key);
      if (!existing || CONFIDENCE_RANK[ep.confidence] > CONFIDENCE_RANK[existing.confidence]) {
        endpointMap.set(key, ep);
      }
    }
  }

  const apiBases = [...baseMap.values()].slice(0, 60);
  const endpoints = [...endpointMap.values()]
    .sort((a, b) => CONFIDENCE_RANK[b.confidence] - CONFIDENCE_RANK[a.confidence] || a.path.localeCompare(b.path))
    .slice(0, 150);

  return {
    apiBases,
    endpoints,
    summary: {
      totalBaseUrls: apiBases.length,
      totalEndpoints: endpoints.length,
      graphqlCount: endpoints.filter((e) => e.category === 'GraphQL').length,
      websocketCount: endpoints.filter((e) => e.category === 'WebSocket').length,
      supabaseCount: endpoints.filter((e) => e.category === 'Supabase').length,
      firebaseCount: endpoints.filter((e) => e.category === 'Firebase').length,
      restCount: endpoints.filter((e) => e.category === 'REST / Backend API').length,
      configVarCount: new Set([
        ...apiBases.map((b) => b.configVariable).filter(Boolean),
        ...endpoints.map((e) => e.configVariable).filter(Boolean)
      ]).size
    }
  };
}
