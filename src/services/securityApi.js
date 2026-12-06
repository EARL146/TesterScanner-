const API_BASE_URL = (import.meta.env.VITE_SECURITY_API_URL || '').replace(/\/+$/, '');

const HISTORY_KEY = 'testerscan.assessments.v1';
const UNLOCKED_KEY = 'testerscan.unlocked.v1';
const MAX_HISTORY = 50;

const ALLOWED_PAYPAL_HOSTS = new Set(['www.paypal.com', 'www.sandbox.paypal.com']);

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

export function isTrustedPayPalUrl(rawUrl) {
  if (!rawUrl) return false;
  try {
    const parsed = new URL(String(rawUrl));
    return parsed.protocol === 'https:' && ALLOWED_PAYPAL_HOSTS.has(parsed.hostname.toLowerCase());
  } catch {
    return false;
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
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ url, authorized }),
    signal
  });

  const payload = await response.json().catch(() => ({}));
  if (response.status === 404) {
    throw new Error('Live assessments are not enabled on the connected service yet. Try again after the assessment service is updated.');
  }
  if (!response.ok || !payload.success || !payload.assessment) {
    throw new Error(payload.error || `Assessment service returned ${response.status}.`);
  }
  return payload.assessment;
}

export function readAssessments() {
  try {
    const value = JSON.parse(localStorage.getItem(HISTORY_KEY) || '[]');
    return Array.isArray(value) ? value.filter(isValidStoredAssessment).slice(0, MAX_HISTORY) : [];
  } catch {
    return [];
  }
}

export function saveAssessment(assessment) {
  if (!isValidStoredAssessment(assessment)) {
    return { saved: false, history: readAssessments() };
  }
  const history = [assessment, ...readAssessments().filter((item) => item.id !== assessment.id)].slice(0, MAX_HISTORY);
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(history));
  } catch {
    return { saved: false, history: [assessment, ...readAssessments()] };
  }
  return { saved: true, history };
}

export function findAssessment(id) {
  return readAssessments().find((item) => item.id === id) || null;
}

export function removeAssessments() {
  localStorage.removeItem(HISTORY_KEY);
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

export async function fetchPayPalConfig() {
  const response = await fetch(`${API_BASE_URL}/api/paypal/config`, {
    headers: { Accept: 'application/json' }
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    return { enabled: false, mode: 'sandbox', price: '5.00', currency: 'USD' };
  }
  return payload;
}

export async function createPayPalOrder({ host, returnUrl, cancelUrl }) {
  const response = await fetch(`${API_BASE_URL}/api/paypal/create-order`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ host, returnUrl, cancelUrl })
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success || !payload.approveUrl) {
    throw new Error(payload.error || 'Could not start PayPal checkout.');
  }
  if (!isTrustedPayPalUrl(payload.approveUrl)) {
    throw new Error('Checkout redirect URL did not pass security validation.');
  }
  return payload;
}

export async function capturePayPalOrder(orderId, host) {
  const response = await fetch(`${API_BASE_URL}/api/paypal/capture-order`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
    body: JSON.stringify({ orderId, host })
  });
  const payload = await response.json().catch(() => ({}));
  if (!response.ok || !payload.success) {
    throw new Error(payload.error || 'Could not verify PayPal payment.');
  }
  return payload;
}

export function readUnlockedReceipts() {
  try {
    const parsed = JSON.parse(localStorage.getItem(UNLOCKED_KEY) || '{}');
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
    const safeMap = Object.create(null);
    for (const [key, value] of Object.entries(parsed)) {
      if (
        key !== '__proto__' &&
        key !== 'constructor' &&
        key !== 'prototype' &&
        /^[a-z0-9.-]{1,253}$/.test(key) &&
        value &&
        typeof value === 'object' &&
        typeof value.orderId === 'string' &&
        /^[A-Z0-9]{8,36}$/i.test(value.orderId)
      ) {
        safeMap[key] = {
          orderId: value.orderId,
          paidAt: typeof value.paidAt === 'string' ? value.paidAt : '',
          signature: typeof value.signature === 'string' ? value.signature : ''
        };
      }
    }
    return safeMap;
  } catch {
    return {};
  }
}

export function getUnlockedReceipt(host) {
  if (!host) return null;
  const key = String(host).toLowerCase();
  const receipts = readUnlockedReceipts();
  return Object.prototype.hasOwnProperty.call(receipts, key) ? receipts[key] : null;
}

export function saveUnlockedReceipt(host, receipt) {
  if (!host || !receipt?.orderId) return;
  const key = String(host).toLowerCase();
  if (!/^[a-z0-9.-]{1,253}$/.test(key)) return;
  const receipts = readUnlockedReceipts();
  receipts[key] = {
    orderId: String(receipt.orderId),
    paidAt: receipt.paidAt || new Date().toISOString(),
    signature: receipt.signature || ''
  };
  try {
    localStorage.setItem(UNLOCKED_KEY, JSON.stringify(receipts));
  } catch {
    // Unlocked state remains active in memory if storage is full.
  }
}
