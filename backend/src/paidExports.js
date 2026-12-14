import { getAuthenticatedUser } from './auth.js';
import { verifyPaidAccess } from './billing.js';
import { parseBoundedJson } from './http.js';
import { executeMaxAudit } from './maxAudit.js';
import {
  buildAiFixPrompt,
  buildMaxZipBundleFiles,
  buildRemediationMarkdownReport
} from './reportGenerator.js';
import { executeSecretScan } from './secretScanner.js';
import { saveUserAssessmentToDb } from './userAssessments.js';
import { createZipArchive } from './zipBuilder.js';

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

function safeFileSlug(host) {
  return String(host || 'domain').toLowerCase().replace(/[^a-z0-9.-]/g, '-').replace(/-+/g, '-').slice(0, 80) || 'domain';
}

function normalizeRequestedTier(rawTier, fallback = 'pro') {
  const clean = String(rawTier || fallback).trim().toLowerCase();
  return clean === 'max' ? 'max' : 'pro';
}

async function ensureEnrichedReport(request, env, { report, tier }) {
  if (!report || typeof report !== 'object' || !report.host) {
    throw new Error('A completed website assessment report is required.');
  }

  const targetUrl = report.url || `https://${report.host}/`;
  let secretScan = report.secretScan && report.secretScan.summary ? report.secretScan : null;
  let maxAudit = report.maxAudit && report.maxAudit.executiveSummary ? report.maxAudit : null;
  let mutated = false;

  // Part 2.A.1: Never export paid outputs with "Not run" or "Pending" frontendScan.
  if (!secretScan) {
    secretScan = await executeSecretScan({
      url: targetUrl,
      authorized: true
    });
    mutated = true;
  }

  if (tier === 'max' && !maxAudit) {
    maxAudit = await executeMaxAudit({
      url: targetUrl,
      authorized: true,
      assessment: report,
      secretScan
    });
    mutated = true;
  }

  const enriched = {
    ...report,
    secretScan,
    ...(tier === 'max' ? { maxAudit } : {})
  };

  if (mutated && enriched.id) {
    const authUser = await getAuthenticatedUser(request, env).catch(() => null);
    if (authUser?.id) {
      await saveUserAssessmentToDb(env, authUser.id, enriched).catch(() => {});
    }
  }

  return { enriched, secretScan, maxAudit };
}

function forbiddenUpgradeResponse(requiredPlan, currentPlan, corsHeaders) {
  const planName = requiredPlan === 'max' ? 'Max (₱290)' : 'Pro (₱58)';
  return jsonResponse({
    success: false,
    upgradeRequired: true,
    requiredPlan,
    currentPlan: currentPlan || 'free',
    error: `An active TesterScan ${planName} plan is required to access this feature. Upgrade your plan to unlock.`
  }, 403, corsHeaders);
}

export async function handlePaidAiPrompt(request, env, corsHeaders = {}) {
  const parsed = await parseBoundedJson(request, 350_000, 'AI prompt export request is too large.');
  if (!parsed.ok) {
    return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  }
  const body = parsed.body || {};
  const tier = normalizeRequestedTier(body.tier, 'pro');

  const access = await verifyPaidAccess(request, env, {
    orderId: body.orderId,
    orderToken: body.orderToken,
    requiredPlan: tier
  });
  if (!access.allowed) {
    return forbiddenUpgradeResponse(tier, access.plan, corsHeaders);
  }

  try {
    const { enriched, secretScan, maxAudit } = await ensureEnrichedReport(request, env, {
      report: body.report,
      tier
    });
    const prompt = buildAiFixPrompt(enriched, { tier });
    return jsonResponse({
      success: true,
      plan: tier === 'max' ? 'Max' : 'Pro',
      prompt,
      secretScan,
      ...(tier === 'max' ? { maxAudit } : {})
    }, 200, corsHeaders);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Could not generate AI fix prompt.';
    const status = /required|valid|public domain/i.test(message) ? 400 : 422;
    return jsonResponse({ success: false, error: message }, status, corsHeaders);
  }
}

export async function handlePaidMarkdownExport(request, env, corsHeaders = {}) {
  const parsed = await parseBoundedJson(request, 350_000, 'Report export request is too large.');
  if (!parsed.ok) {
    return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  }
  const body = parsed.body || {};
  const tier = normalizeRequestedTier(body.tier, 'pro');

  const access = await verifyPaidAccess(request, env, {
    orderId: body.orderId,
    orderToken: body.orderToken,
    requiredPlan: tier
  });
  if (!access.allowed) {
    return forbiddenUpgradeResponse(tier, access.plan, corsHeaders);
  }

  try {
    const { enriched, secretScan, maxAudit } = await ensureEnrichedReport(request, env, {
      report: body.report,
      tier
    });
    const markdown = buildRemediationMarkdownReport(enriched, { tier });
    const slug = safeFileSlug(enriched.host);
    const filename = tier === 'max' ? `testerscan-max-${slug}.md` : `testerscan-pro-${slug}.md`;

    const url = new URL(request.url);
    if (url.searchParams.get('format') === 'raw' || (request.headers.get('Accept') || '').includes('text/markdown')) {
      return new Response(markdown, {
        status: 200,
        headers: {
          ...corsHeaders,
          'Content-Type': 'text/markdown; charset=utf-8',
          'Content-Disposition': `attachment; filename="${filename}"`,
          'Cache-Control': 'no-store'
        }
      });
    }

    return jsonResponse({
      success: true,
      plan: tier === 'max' ? 'Max' : 'Pro',
      filename,
      markdown,
      secretScan,
      ...(tier === 'max' ? { maxAudit } : {})
    }, 200, corsHeaders);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Could not export remediation report.';
    const status = /required|valid|public domain/i.test(message) ? 400 : 422;
    return jsonResponse({ success: false, error: message }, status, corsHeaders);
  }
}

export async function handlePaidMaxZipBundle(request, env, corsHeaders = {}) {
  const parsed = await parseBoundedJson(request, 350_000, 'Bundle export request is too large.');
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
    return forbiddenUpgradeResponse('max', access.plan, corsHeaders);
  }

  try {
    const { enriched } = await ensureEnrichedReport(request, env, {
      report: body.report,
      tier: 'max'
    });
    const files = buildMaxZipBundleFiles(enriched);
    const zipBytes = createZipArchive(files);
    const slug = safeFileSlug(enriched.host);
    const filename = `testerscan-max-bundle-${slug}.zip`;

    return new Response(zipBytes, {
      status: 200,
      headers: {
        ...corsHeaders,
        'Content-Type': 'application/zip',
        'Content-Disposition': `attachment; filename="${filename}"`,
        'X-TesterScan-Plan': 'max',
        'Cache-Control': 'no-store'
      }
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Could not generate Max remediation ZIP bundle.';
    const status = /required|valid|public domain/i.test(message) ? 400 : 422;
    return jsonResponse({ success: false, error: message }, status, corsHeaders);
  }
}
