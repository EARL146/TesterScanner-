const RAW_API_BASE_URL = (import.meta.env.VITE_SECURITY_API_URL || '').replace(/\/+$/, '');
const API_BASE_URL = (() => {
  if (!RAW_API_BASE_URL) return '';
  if (typeof window !== 'undefined' && window.location?.protocol === 'https:') {
    try {
      const parsed = new URL(RAW_API_BASE_URL);
      if (parsed.hostname === 'localhost' || parsed.hostname === '127.0.0.1' || parsed.hostname === '::1') {
        return '';
      }
    } catch {
      return '';
    }
  }
  return RAW_API_BASE_URL;
})();
export const GOOGLE_CLIENT_ID = String(import.meta.env.VITE_GOOGLE_CLIENT_ID || '').trim();

const LEGACY_HISTORY_KEY = 'testerscan.assessments.v1';
const HISTORY_KEY_PREFIX = 'testerscan.assessments.v2.';
const PAID_PLAN_KEY = 'testerscan.plan.v1';
const MAX_HISTORY = 50;

function historyKeyFor(scopeId) {
  const clean = String(scopeId || '').trim();
  return `${HISTORY_KEY_PREFIX}${clean || 'guest'}`;
}

export function clearLegacySharedHistory() {
  try {
    localStorage.removeItem(LEGACY_HISTORY_KEY);
  } catch {
    // Ignore storage errors.
  }
}

export async function signInWithGoogleCredential(credential, expectedEmail = '') {
  const response = await fetch(`${API_BASE_URL}/api/auth/google`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ credential, expectedEmail: String(expectedEmail || '').trim().toLowerCase() })
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success || !payload.user) {
    const error = new Error(payload.error || 'Google sign-in could not be completed.');
    error.status = response.status;
    throw error;
  }
  return payload;
}

export async function requestEmailSignInCode(email) {
  const response = await fetch(`${API_BASE_URL}/api/auth/email/request-code`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ email: String(email || '').trim().toLowerCase() })
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success || !payload.challengeId) {
    const error = new Error(payload.error || 'Could not send a Gmail sign-in code.');
    error.status = response.status;
    error.retryAfterSeconds = payload.retryAfterSeconds;
    throw error;
  }
  return payload;
}

export function startTikTokSignIn() {
  window.location.assign(`${API_BASE_URL}/api/auth/tiktok/start`);
}

export async function verifyEmailSignInCode({ email, challengeId, code }) {
  const response = await fetch(`${API_BASE_URL}/api/auth/email/verify-code`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      email: String(email || '').trim().toLowerCase(),
      challengeId,
      code: String(code || '').trim()
    })
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success || !payload.user) {
    const error = new Error(payload.error || 'Gmail sign-in could not be completed.');
    error.status = response.status;
    error.attemptsRemaining = payload.attemptsRemaining;
    throw error;
  }
  return payload;
}

export async function claimChristmasPass(plan, verification) {
  const response = await fetch(`${API_BASE_URL}/api/billing/christmas`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ plan, ...verification })
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok || !result.success || !(verification.token ? result.challenge : result.user?.christmasExpiresAt)) {
    const error = new Error(result.error || 'Could not activate your Christmas pass. Please try again.');
    error.status = response.status;
    throw error;
  }
  return result;
}

export async function promoPreference(userId, optedIn) {
  const response = await fetch(`${API_BASE_URL}/api/auth/promo`, {
    credentials: 'include',
    cache: 'no-store',
    ...(optedIn === undefined ? {} : {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ userId, optedIn })
    })
  });
  const result = await response.json();
  if (!response.ok || !result.success || result.userId !== userId || typeof result.optedIn !== 'boolean') {
    throw new Error('Email preference unavailable');
  }
  return result.optedIn;
}

export async function fetchAuthSession() {
  const response = await fetch(`${API_BASE_URL}/api/auth/session`, {
    credentials: 'include',
    headers: { Accept: 'application/json' }
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    const error = new Error(payload.error || 'Could not check the account session.');
    error.status = response.status;
    throw error;
  }
  return payload;
}

export async function recordPageView(path) {
  return fetch(`${API_BASE_URL}/api/analytics/view`, {
    method: 'POST',
    credentials: 'include',
    keepalive: true,
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ path: String(path || '/') })
  });
}

export async function fetchVisitorAnalytics(days = 7) {
  const range = Math.min(30, Math.max(7, Number(days) || 7));
  const response = await fetch(`${API_BASE_URL}/api/admin/analytics?days=${range}`, {
    credentials: 'include',
    headers: { Accept: 'application/json' }
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    const error = new Error(payload.error || 'Could not load visitor analytics.');
    error.status = response.status;
    throw error;
  }
  return payload;
}

export async function signOutFromAccount() {
  const response = await fetch(`${API_BASE_URL}/api/auth/logout`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: '{}'
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    throw new Error(payload.error || 'Could not sign out.');
  }
  return payload;
}

export function safeExternalUrl(rawUrl) {
  if (!rawUrl) return '#';
  try {
    const parsed = new URL(String(rawUrl));
    if (!['https:', 'http:'].includes(parsed.protocol)) return '#';
    if (parsed.username || parsed.password) return '#';
    return parsed.href;
  } catch {
    return '#';
  }
}

function safeFileSlug(value) {
  return String(value || 'site').toLowerCase().replace(/[^a-z0-9.-]/g, '-').replace(/-+/g, '-').slice(0, 80) || 'site';
}

function isValidStoredAssessment(item) {
  return Boolean(
    item &&
    typeof item === 'object' &&
    typeof item.id === 'string' &&
    item.id.length <= 80 &&
    typeof item.host === 'string' &&
    /^[a-z0-9.-]{1,253}$/i.test(item.host)
  );
}

export async function assessWebsite({ url, authorized, signal }) {
  const response = await fetch(`${API_BASE_URL}/api/assess`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ url, authorized }),
    signal
  });

  const payload = await response.json().catch(() => ({}));
  if (response.status === 404) {
    throw new Error('Live assessments are not enabled on the connected service yet. Try again after the assessment service is updated.');
  }
  if (!response.ok || !payload.success || !payload.assessment) {
    const error = new Error(payload.error || `Assessment service returned ${response.status}.`);
    error.status = response.status;
    error.authRequired = Boolean(payload.authRequired);
    throw error;
  }
  return payload.assessment;
}

export async function fetchUserAssessments({ signal } = {}) {
  const response = await fetch(`${API_BASE_URL}/api/assessments`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    const error = new Error(payload.error || 'Could not load your saved assessments.');
    error.status = response.status;
    throw error;
  }
  return {
    assessments: Array.isArray(payload.assessments) ? payload.assessments.filter(isValidStoredAssessment).slice(0, MAX_HISTORY) : [],
    domainsScannedCount: Math.max(0, Number(payload.domainsScannedCount || 0))
  };
}

export async function updateUserAssessment(assessment, { signal } = {}) {
  const response = await fetch(`${API_BASE_URL}/api/assessments/update`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ assessment }),
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    throw new Error(payload.error || 'Could not update your saved assessment.');
  }
  return payload;
}

export async function clearUserAssessments({ signal } = {}) {
  const response = await fetch(`${API_BASE_URL}/api/assessments/clear`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: '{}',
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    throw new Error(payload.error || 'Could not clear your account assessments.');
  }
  return payload;
}

export async function runSecretScan({ url, authorized, orderId, orderToken, signal }) {
  const response = await fetch(`${API_BASE_URL}/api/secret-scan`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      url,
      authorized,
      ...(orderId ? { orderId } : {}),
      ...(orderToken ? { orderToken } : {})
    }),
    signal
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success || !payload.secretScan) {
    const error = new Error(payload.error || `Frontend scan service returned ${response.status}.`);
    error.status = response.status;
    error.upgradeRequired = Boolean(payload.upgradeRequired);
    throw error;
  }
  return payload.secretScan;
}

export async function runMaxAudit({ url, report, secretScan, authorized = true, orderId, orderToken, signal }) {
  const response = await fetch(`${API_BASE_URL}/api/max-audit`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      url: url || report?.url,
      authorized,
      report,
      secretScan: secretScan || report?.secretScan || null,
      ...(orderId ? { orderId } : {}),
      ...(orderToken ? { orderToken } : {})
    }),
    signal
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success || !payload.maxAudit) {
    const error = new Error(payload.error || `Max audit service returned ${response.status}.`);
    error.status = response.status;
    error.upgradeRequired = Boolean(payload.upgradeRequired);
    throw error;
  }
  return payload.maxAudit;
}

export async function fetchPaidAiPrompt({ report, tier = 'pro', orderId, orderToken, signal }) {
  const response = await fetch(`${API_BASE_URL}/api/reports/ai-prompt`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      report,
      tier,
      ...(orderId ? { orderId } : {}),
      ...(orderToken ? { orderToken } : {})
    }),
    signal
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success || !payload.prompt) {
    const error = new Error(payload.error || `AI prompt export returned ${response.status}.`);
    error.status = response.status;
    error.upgradeRequired = Boolean(payload.upgradeRequired);
    throw error;
  }
  return payload;
}

export async function fetchPaidMarkdownReport({ report, tier = 'pro', orderId, orderToken, signal }) {
  const response = await fetch(`${API_BASE_URL}/api/reports/export`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      report,
      tier,
      ...(orderId ? { orderId } : {}),
      ...(orderToken ? { orderToken } : {})
    }),
    signal
  });

  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success || !payload.markdown) {
    const error = new Error(payload.error || `Report export returned ${response.status}.`);
    error.status = response.status;
    error.upgradeRequired = Boolean(payload.upgradeRequired);
    throw error;
  }
  return payload;
}

export async function downloadPaidMaxZipBundle({ report, orderId, orderToken, signal }) {
  const response = await fetch(`${API_BASE_URL}/api/reports/bundle`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/zip, application/json' },
    body: JSON.stringify({
      report,
      ...(orderId ? { orderId } : {}),
      ...(orderToken ? { orderToken } : {})
    }),
    signal
  });

  if (!response.ok) {
    const payload = await response.json().catch(() => ({}));
    const error = new Error(payload.error || `ZIP bundle export returned ${response.status}.`);
    error.status = response.status;
    error.upgradeRequired = Boolean(payload.upgradeRequired);
    throw error;
  }

  const blob = await response.blob();
  const slug = safeFileSlug(report?.host);
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = `testerscan-max-bundle-${slug}.zip`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 0);
  return { downloaded: true, filename: `testerscan-max-bundle-${slug}.zip` };
}

export function readPaidEntitlement() {
  try {
    const raw = JSON.parse(localStorage.getItem(PAID_PLAN_KEY) || 'null');
    if (!raw || typeof raw !== 'object') return null;
    if (raw.plan !== 'pro' && raw.plan !== 'max') return null;
    if (raw.planExpiresAt) {
      const expires = new Date(String(raw.planExpiresAt).includes('T') ? raw.planExpiresAt : `${String(raw.planExpiresAt).replace(' ', 'T')}Z`);
      if (!Number.isNaN(expires.getTime()) && expires.getTime() <= Date.now()) {
        localStorage.removeItem(PAID_PLAN_KEY);
        return null;
      }
    }
    return raw;
  } catch {
    return null;
  }
}

export function savePaidEntitlement(entitlement) {
  if (!entitlement || (entitlement.plan !== 'pro' && entitlement.plan !== 'max')) return null;
  const record = {
    orderId: entitlement.orderId || null,
    orderToken: entitlement.orderToken || null,
    plan: entitlement.plan,
    email: entitlement.email || '',
    referenceNo: entitlement.referenceNo || null,
    planExpiresAt: entitlement.planExpiresAt || null
  };
  try {
    localStorage.setItem(PAID_PLAN_KEY, JSON.stringify(record));
  } catch {
    // Keep in-memory state if storage is unavailable.
  }
  return record;
}

export function clearPaidEntitlement() {
  try {
    localStorage.removeItem(PAID_PLAN_KEY);
  } catch {
    // Ignore storage errors.
  }
}

export async function createQrPaymentOrder({ email, plan, signal } = {}) {
  const response = await fetch(`${API_BASE_URL}/api/create-order`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      email: String(email || '').trim().toLowerCase(),
      plan: String(plan || '').trim().toLowerCase()
    }),
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    const error = new Error(payload.error || 'Could not create your QR payment order.');
    error.status = response.status;
    throw error;
  }
  return payload;
}

export async function fetchQrOrderStatus(orderId, { orderToken = '', signal } = {}) {
  const params = new URLSearchParams({ orderId: String(orderId) });
  if (orderToken) params.set('token', orderToken);
  const response = await fetch(`${API_BASE_URL}/api/order-status?${params.toString()}`, {
    method: 'GET',
    credentials: 'include',
    headers: { Accept: 'application/json' },
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    const error = new Error(payload.error || 'Could not check payment status.');
    error.status = response.status;
    throw error;
  }
  return payload;
}

export async function claimQrReference({ orderId, orderToken = '', referenceNo, signal } = {}) {
  const response = await fetch(`${API_BASE_URL}/api/claim-reference`, {
    method: 'POST',
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({
      orderId,
      ...(orderToken ? { orderToken } : {}),
      referenceNo: String(referenceNo || '').trim()
    }),
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    const error = new Error(payload.error || 'Could not verify that reference number.');
    error.status = response.status;
    throw error;
  }
  return payload;
}

export async function recordHeroVisit({ signal } = {}) {
  const response = await fetch(`${API_BASE_URL}/api/stats/visit`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: '{}',
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.error || 'Could not load site metrics.');
  }
  return {
    visitors: Math.max(0, Number(payload.visitors || 0)),
    domainsScanned: Math.max(0, Number(payload.domainsScanned || 0))
  };
}

export async function fetchHeroStats({ signal } = {}) {
  const response = await fetch(`${API_BASE_URL}/api/stats`, {
    method: 'GET',
    headers: { Accept: 'application/json' },
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok) {
    throw new Error(payload.error || 'Could not load site metrics.');
  }
  return {
    visitors: Math.max(0, Number(payload.visitors || 0)),
    domainsScanned: Math.max(0, Number(payload.domainsScanned || 0))
  };
}

export function readAssessments(scopeId = 'guest') {
  try {
    const value = JSON.parse(localStorage.getItem(historyKeyFor(scopeId)) || '[]');
    return Array.isArray(value) ? value.filter(isValidStoredAssessment).slice(0, MAX_HISTORY) : [];
  } catch {
    return [];
  }
}

export function writeAssessments(items = [], scopeId = 'guest') {
  const cleaned = Array.isArray(items) ? items.filter(isValidStoredAssessment).slice(0, MAX_HISTORY) : [];
  try {
    localStorage.setItem(historyKeyFor(scopeId), JSON.stringify(cleaned));
    return { saved: true, history: cleaned };
  } catch {
    return { saved: false, history: cleaned };
  }
}

export function saveAssessment(assessment, scopeId = 'guest') {
  if (!isValidStoredAssessment(assessment)) {
    return { saved: false, history: readAssessments(scopeId) };
  }
  const history = [assessment, ...readAssessments(scopeId).filter((item) => item.id !== assessment.id)].slice(0, MAX_HISTORY);
  try {
    localStorage.setItem(historyKeyFor(scopeId), JSON.stringify(history));
  } catch {
    return { saved: false, history };
  }
  return { saved: true, history };
}

export function findAssessment(id, scopeId = 'guest') {
  return readAssessments(scopeId).find((item) => item.id === id) || null;
}

export function removeAssessments(scopeId = 'guest') {
  try {
    localStorage.removeItem(historyKeyFor(scopeId));
    localStorage.removeItem(LEGACY_HISTORY_KEY);
  } catch {
    // Ignore storage errors.
  }
}

export function downloadAssessment(assessment) {
  const slug = safeFileSlug(assessment?.host);
  const shortId = safeFileSlug(String(assessment?.id || '').slice(0, 8));
  const blob = new Blob([JSON.stringify(assessment, null, 2)], { type: 'application/json' });
  const link = document.createElement('a');
  link.href = URL.createObjectURL(blob);
  link.download = `testerscanner-${slug}-${shortId}.json`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 0);
}

export function formatDate(value) {
  if (!value) return 'Date unavailable';
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) return 'Date unavailable';
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' }).format(date);
}

export function riskTone(risk) {
  if (risk === 'High' || risk === 'Critical') return 'critical';
  if (risk === 'Medium') return 'warning';
  if (risk === 'Guarded') return 'guarded';
  return 'success';
}

// Explains why plan checkout is currently unavailable.
export function describePlanUnavailable(plan, planName) {
  switch (plan?.reason) {
    case 'billing_paused':
      return 'Pro and Max checkout are paused while payment setup is updated. No payment will be taken.';
    case 'database_unavailable':
      return `${planName} QR checkout requires the connected Cloudflare D1 database.`;
    default:
      return `${planName} checkout is currently unavailable. Please try again shortly.`;
  }
}

export async function fetchBillingConfig() {
  try {
    const response = await fetch(`${API_BASE_URL}/api/billing/config`, {
      headers: { Accept: 'application/json' }
    });
    const payload = await response.json().catch(() => ({}));
    if (response.ok && payload.success) return payload;
  } catch {
    // Allow modal to attempt live QR order creation against the configured API.
  }

  return {
    enabled: true,
    provider: 'qrph',
    mode: 'live',
    price: '290',
    currency: 'PHP',
    qrUrl: '/qr/payment-qr.png',
    mayaQrUrl: '/qr/maya-qr.png',
    subscriptionPlans: {
      pro: { enabled: true, price: '58', usdPrice: '1.00', currency: 'PHP', interval: 'month', reason: null },
      max: { enabled: true, price: '290', usdPrice: '5.00', currency: 'PHP', interval: 'month', reason: null }
    }
  };
}

export async function requestContactOtp({ fullName, email, subject, message, challengeId, signal }) {
  const response = await fetch(`${API_BASE_URL}/api/contact/request-otp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ fullName, email, subject, message, ...(challengeId ? { challengeId } : {}) }),
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    const error = new Error(payload.error || 'Could not send Gmail verification code.');
    error.status = response.status;
    error.retryAfterSeconds = payload.retryAfterSeconds;
    throw error;
  }
  return payload;
}

export async function verifyContactOtp({ challengeId, otp, fullName, email, subject, message, signal }) {
  const response = await fetch(`${API_BASE_URL}/api/contact/verify-otp`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ challengeId, otp, fullName, email, subject, message }),
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success || !payload.verified) {
    const error = new Error(payload.error || 'Verification code could not be verified.');
    error.status = response.status;
    error.attemptsRemaining = payload.attemptsRemaining;
    throw error;
  }
  return payload;
}

export async function sendContactMessage({ challengeId, verificationToken, fullName, email, subject, message, signal }) {
  const response = await fetch(`${API_BASE_URL}/api/contact/send`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ challengeId, verificationToken, fullName, email, subject, message }),
    signal
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    const error = new Error(payload.error || 'Could not deliver your message.');
    error.status = response.status;
    throw error;
  }
  return payload;
}
