const BOT_UA_REGEX = /bot|crawler|spider|headless|curl|wget|python|postman/i;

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

async function sha256Hex(value) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(value)));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, '0')).join('');
}

export function isBotUserAgent(userAgent) {
  const ua = String(userAgent || '').trim();
  if (!ua) return true;
  return BOT_UA_REGEX.test(ua);
}

export async function readSiteStats(env) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return { visitors: 0, domainsScanned: 0 };
  }

  await env.DB.prepare(`
    INSERT OR IGNORE INTO site_stats (id, visitors, domains_scanned)
    VALUES (1, 0, 0)
  `).run();

  const row = await env.DB.prepare(`
    SELECT visitors, domains_scanned AS domainsScanned
    FROM site_stats
    WHERE id = 1
    LIMIT 1
  `).first();

  return {
    visitors: Math.max(0, Number(row?.visitors || 0)),
    domainsScanned: Math.max(0, Number(row?.domainsScanned || 0))
  };
}

export async function incrementDomainsScanned(env) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') return false;
  try {
    await env.DB.prepare(`
      INSERT INTO site_stats (id, visitors, domains_scanned)
      VALUES (1, 0, 1)
      ON CONFLICT(id) DO UPDATE SET domains_scanned = domains_scanned + 1
    `).run();
    return true;
  } catch (error) {
    console.error('Could not increment domains_scanned:', error instanceof Error ? error.message : 'database error');
    return false;
  }
}

export async function handleGetStats(_request, env, corsHeaders = {}) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: true, visitors: 0, domainsScanned: 0 }, 200, corsHeaders);
  }
  try {
    const stats = await readSiteStats(env);
    return jsonResponse({ success: true, ...stats }, 200, corsHeaders);
  } catch (error) {
    console.error('Could not read site stats:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not load site metrics.' }, 500, corsHeaders);
  }
}

export async function handleRecordVisit(request, env, corsHeaders = {}) {
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: true, visitors: 0, domainsScanned: 0 }, 200, corsHeaders);
  }

  try {
    const userAgent = request.headers.get('User-Agent') || '';
    if (isBotUserAgent(userAgent)) {
      const stats = await readSiteStats(env);
      return jsonResponse({ success: true, ...stats }, 200, corsHeaders);
    }

    const clientIp = request.headers.get('CF-Connecting-IP') || 'unknown';
    const visitDate = new Date().toISOString().slice(0, 10);
    const visitorHash = await sha256Hex(`${clientIp}|${userAgent}|${visitDate}`);

    const inserted = await env.DB.prepare(`
      INSERT OR IGNORE INTO daily_visitors (visitor_hash, visit_date)
      VALUES (?, ?)
    `).bind(visitorHash, visitDate).run();

    if (Number(inserted?.meta?.changes || 0) > 0) {
      await env.DB.prepare(`
        INSERT INTO site_stats (id, visitors, domains_scanned)
        VALUES (1, 1, 0)
        ON CONFLICT(id) DO UPDATE SET visitors = visitors + 1
      `).run();
    }

    const stats = await readSiteStats(env);
    return jsonResponse({ success: true, ...stats }, 200, corsHeaders);
  } catch (error) {
    console.error('Could not record hero visit:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not record site visit.' }, 500, corsHeaders);
  }
}
