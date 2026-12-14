const REDIS_RATE_LIMIT_PREFIX = 'testerscan:rate-limit:';
const REDIS_RATE_LIMIT_TIMEOUT_MS = 4_000;

const ATOMIC_INCREMENT_SCRIPT = `
local limit = tonumber(ARGV[1])
local ttl = tonumber(ARGV[2])
for i = 1, #KEYS do
  local current = tonumber(redis.call('GET', KEYS[i]) or '0')
  local remaining = redis.call('TTL', KEYS[i])
  if current > 0 and remaining < 0 then
    redis.call('EXPIRE', KEYS[i], ttl)
  end
  if current >= limit then
    return {0, current}
  end
end
for i = 1, #KEYS do
  redis.call('INCR', KEYS[i])
  redis.call('EXPIRE', KEYS[i], ttl)
end
return {1}
`;

function getRedisConfig(env) {
  const rawUrl = String(env?.UPSTASH_REDIS_REST_URL || '').trim();
  const token = String(env?.UPSTASH_REDIS_REST_TOKEN || '').trim();
  if (!rawUrl || !token) return null;

  try {
    const url = new URL(rawUrl);
    if (
      url.protocol !== 'https:' ||
      !url.hostname.toLowerCase().endsWith('.upstash.io') ||
      url.username ||
      url.password ||
      (url.pathname !== '/' && url.pathname !== '') ||
      url.search ||
      url.hash
    ) return null;
    return { url: url.toString(), token };
  } catch {
    return null;
  }
}

export function hasRateLimitStore(env) {
  return Boolean(getRedisConfig(env) || env?.SCAN_LIMITS);
}

async function checkWithRedis(env, keys, limit, ttlSeconds) {
  const config = getRedisConfig(env);
  if (!config) throw new Error('Redis REST settings are incomplete or invalid.');

  const command = [
    'EVAL',
    ATOMIC_INCREMENT_SCRIPT,
    String(keys.length),
    ...keys.map((key) => `${REDIS_RATE_LIMIT_PREFIX}${key}`),
    String(limit),
    String(ttlSeconds)
  ];
  const response = await fetch(config.url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${config.token}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify(command),
    signal: AbortSignal.timeout(REDIS_RATE_LIMIT_TIMEOUT_MS)
  });
  const body = await response.json().catch(() => ({}));
  if (!response.ok || body.error || !Array.isArray(body.result)) {
    throw new Error('Redis rate-limit request failed.');
  }

  const allowed = Number(body.result[0]);
  if (allowed !== 0 && allowed !== 1) throw new Error('Redis rate-limit response was invalid.');
  return allowed === 1;
}

async function checkWithKv(env, keys, limit, ttlSeconds) {
  const kv = env?.SCAN_LIMITS;
  if (!kv) return null;

  const counts = await Promise.all(keys.map(async (key) => {
    const value = Number.parseInt((await kv.get(key)) || '0', 10);
    return Number.isFinite(value) && value > 0 ? value : 0;
  }));
  if (counts.some((count) => count >= limit)) return false;

  await Promise.all(keys.map((key, index) => kv.put(key, String(counts[index] + 1), { expirationTtl: ttlSeconds })));
  return true;
}

/**
 * Atomically increments one or more counters with an expiring activity window in Upstash Redis.
 * Cloudflare KV remains the fallback and holds other short-lived application state.
 * Returns null when no rate-limit store is configured.
 */
export async function checkRateLimit(env, rawKeys, limit, ttlSeconds) {
  const keys = [...new Set((Array.isArray(rawKeys) ? rawKeys : [rawKeys])
    .map((key) => String(key || '').trim())
    .filter((key) => key && key.length <= 256))];
  const safeLimit = Number(limit);
  const safeTtl = Number(ttlSeconds);
  if (!keys.length || keys.length > 8 || !Number.isInteger(safeLimit) || safeLimit < 1 || safeLimit > 100_000 || !Number.isInteger(safeTtl) || safeTtl < 1 || safeTtl > 86_400) {
    throw new TypeError('Invalid rate-limit parameters.');
  }

  if (getRedisConfig(env)) {
    try {
      return await checkWithRedis(env, keys, safeLimit, safeTtl);
    } catch {
      // Keep protection available if Redis is temporarily unreachable.
      const fallback = await checkWithKv(env, keys, safeLimit, safeTtl);
      if (fallback !== null) return fallback;
      return false;
    }
  }

  return checkWithKv(env, keys, safeLimit, safeTtl);
}
