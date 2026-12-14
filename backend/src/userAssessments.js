import { getAuthenticatedUser, isTrustedBrowserRequest } from './auth.js';
import { parseBoundedJson } from './http.js';

const MAX_USER_ASSESSMENTS = 50;
const MAX_REPORT_JSON_BYTES = 250_000;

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

function isValidAssessmentObject(item) {
  return Boolean(
    item &&
    typeof item === 'object' &&
    typeof item.id === 'string' &&
    item.id.length > 0 &&
    item.id.length <= 80 &&
    typeof item.host === 'string' &&
    /^[a-z0-9.-]{1,253}$/i.test(item.host)
  );
}

export async function saveUserAssessmentToDb(env, userId, assessment) {
  if (!env?.DB || typeof env.DB.prepare !== 'function' || !userId || !isValidAssessmentObject(assessment)) {
    return { saved: false, domainsScannedCount: null };
  }

  const reportJson = JSON.stringify(assessment);
  if (reportJson.length > MAX_REPORT_JSON_BYTES) {
    return { saved: false, domainsScannedCount: null };
  }

  const issueCount = Math.max(0, Number(assessment?.summary?.issueCount ?? assessment?.issues?.length ?? 0) || 0);
  const risk = String(assessment.risk || 'Low').slice(0, 32);
  const url = String(assessment.url || `https://${assessment.host}/`).slice(0, 512);
  const assessedAt = String(assessment.assessedAt || new Date().toISOString()).slice(0, 64);

  try {
    await env.DB.batch([
      env.DB.prepare(`
        INSERT INTO user_assessments (id, user_id, host, url, risk, issue_count, report_json, assessed_at, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP)
        ON CONFLICT(id) DO UPDATE SET
          report_json = excluded.report_json,
          risk = excluded.risk,
          issue_count = excluded.issue_count,
          assessed_at = excluded.assessed_at,
          updated_at = CURRENT_TIMESTAMP
        WHERE user_assessments.user_id = excluded.user_id
      `).bind(assessment.id, userId, assessment.host, url, risk, issueCount, reportJson, assessedAt),
      env.DB.prepare(`
        UPDATE users
        SET domains_scanned_count = COALESCE(domains_scanned_count, 0) + 1,
            updated_at = CURRENT_TIMESTAMP
        WHERE id = ?
      `).bind(userId),
      env.DB.prepare(`
        DELETE FROM user_assessments
        WHERE user_id = ?
          AND id NOT IN (
            SELECT id FROM user_assessments
            WHERE user_id = ?
            ORDER BY assessed_at DESC, created_at DESC
            LIMIT ?
          )
      `).bind(userId, userId, MAX_USER_ASSESSMENTS)
    ]);

    const userRow = await env.DB.prepare(`
      SELECT COALESCE(domains_scanned_count, 0) AS domainsScannedCount
      FROM users
      WHERE id = ?
      LIMIT 1
    `).bind(userId).first();

    return {
      saved: true,
      domainsScannedCount: Number(userRow?.domainsScannedCount ?? 0)
    };
  } catch (error) {
    console.error('Could not save user assessment to D1:', error instanceof Error ? error.message : 'database error');
    return { saved: false, domainsScannedCount: null };
  }
}

export async function handleGetUserAssessments(request, env, corsHeaders = {}) {
  const origin = request.headers.get('Origin');
  if ((origin && !isTrustedBrowserRequest(request, corsHeaders)) || request.headers.get('Sec-Fetch-Site') === 'cross-site') {
    return jsonResponse({ success: false, error: 'Assessment history request origin was not accepted.' }, 403, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Assessment storage is not configured.' }, 503, corsHeaders);
  }

  const user = await getAuthenticatedUser(request, env).catch(() => null);
  if (!user?.id) {
    return jsonResponse({ success: false, error: 'Sign in to view your account assessments.' }, 401, corsHeaders);
  }

  try {
    const rows = await env.DB.prepare(`
      SELECT report_json AS reportJson
      FROM user_assessments
      WHERE user_id = ?
      ORDER BY assessed_at DESC, created_at DESC
      LIMIT ?
    `).bind(user.id, MAX_USER_ASSESSMENTS).all();

    const assessments = [];
    for (const row of rows?.results || []) {
      try {
        const parsed = JSON.parse(row.reportJson);
        if (isValidAssessmentObject(parsed)) assessments.push(parsed);
      } catch {
        // Ignore any corrupted JSON row.
      }
    }

    const userRow = await env.DB.prepare(`
      SELECT COALESCE(domains_scanned_count, 0) AS domainsScannedCount
      FROM users
      WHERE id = ?
      LIMIT 1
    `).bind(user.id).first();

    return jsonResponse({
      success: true,
      assessments,
      domainsScannedCount: Math.max(assessments.length, Number(userRow?.domainsScannedCount ?? 0))
    }, 200, corsHeaders);
  } catch (error) {
    console.error('Could not load user assessments from D1:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not load your saved assessments.' }, 500, corsHeaders);
  }
}

export async function handleUpdateUserAssessment(request, env, corsHeaders = {}) {
  if (!isTrustedBrowserRequest(request, corsHeaders)) {
    return jsonResponse({ success: false, error: 'Update request origin was not accepted.' }, 403, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Assessment storage is not configured.' }, 503, corsHeaders);
  }

  const user = await getAuthenticatedUser(request, env).catch(() => null);
  if (!user?.id) {
    return jsonResponse({ success: false, error: 'Sign in to update your assessment.' }, 401, corsHeaders);
  }

  const parsed = await parseBoundedJson(request, MAX_REPORT_JSON_BYTES + 2_048, 'Assessment update payload is too large.');
  if (!parsed.ok) {
    return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  }

  const assessment = parsed.body?.assessment;
  if (!isValidAssessmentObject(assessment)) {
    return jsonResponse({ success: false, error: 'Invalid assessment payload.' }, 400, corsHeaders);
  }

  try {
    const reportJson = JSON.stringify(assessment);
    const updated = await env.DB.prepare(`
      UPDATE user_assessments
      SET report_json = ?, updated_at = CURRENT_TIMESTAMP
      WHERE id = ? AND user_id = ?
    `).bind(reportJson, assessment.id, user.id).run();

    if (Number(updated?.meta?.changes || 0) !== 1) {
      return jsonResponse({ success: false, error: 'Assessment not found for your account.' }, 404, corsHeaders);
    }

    return jsonResponse({ success: true }, 200, corsHeaders);
  } catch (error) {
    console.error('Could not update user assessment in D1:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not update your assessment.' }, 500, corsHeaders);
  }
}

export async function handleClearUserAssessments(request, env, corsHeaders = {}) {
  if (!isTrustedBrowserRequest(request, corsHeaders)) {
    return jsonResponse({ success: false, error: 'Clear request origin was not accepted.' }, 403, corsHeaders);
  }
  if (!env?.DB || typeof env.DB.prepare !== 'function') {
    return jsonResponse({ success: false, error: 'Assessment storage is not configured.' }, 503, corsHeaders);
  }

  const user = await getAuthenticatedUser(request, env).catch(() => null);
  if (!user?.id) {
    return jsonResponse({ success: false, error: 'Sign in to clear your assessments.' }, 401, corsHeaders);
  }

  try {
    await env.DB.prepare(`
      DELETE FROM user_assessments
      WHERE user_id = ?
    `).bind(user.id).run();

    return jsonResponse({ success: true }, 200, corsHeaders);
  } catch (error) {
    console.error('Could not clear user assessments from D1:', error instanceof Error ? error.message : 'database error');
    return jsonResponse({ success: false, error: 'Could not clear your assessment history.' }, 500, corsHeaders);
  }
}
