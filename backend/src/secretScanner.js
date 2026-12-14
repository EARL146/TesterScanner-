import { buildApiInventory, buildLineIndex, discoverApiEndpointsInText, getLineFromIndex } from './apiDiscovery.js';
import { verifyPaidAccess } from './billing.js';
import { parseBoundedJson } from './http.js';
import { checkRateLimit, hasRateLimitStore } from './redisRateLimit.js';
import { displayUrl, REQUEST_TIMEOUT_MS, safeFetchDocument, validateTarget } from './ssrf.js';

export const SECRET_SCAN_LIMITS = {
  MAX_HTML_BYTES: 512 * 1024,
  MAX_SINGLE_BUNDLE_BYTES: 1_500_000,
  MAX_TOTAL_BUNDLE_BYTES: 4_000_000,
  MAX_BUNDLES: 12,
  MAX_ASSET_CANDIDATES: 48,
  MAX_INLINE_SCRIPTS: 32,
  MAX_CONCURRENT_FETCHES: 3,
  SCAN_BUDGET_MS: 22_000,
  MAX_FINDINGS: 120
};

const PLACEHOLDER_TERMS = [
  'example', 'placeholder', 'your_', 'your-', 'replace', 'changeme', 'change_me',
  'dummy', 'sample', 'fake', 'insert_', 'enter_', 'todo', 'fixme', 'redacted',
  'test_only', 'not_set', 'undefined', 'null', 'password123', '12345678',
  'minimum', 'characters', 'required', 'confirm', 'forgot', 'invalid', '••••'
];

function isPlaceholderValue(value) {
  const lower = String(value || '').toLowerCase();
  if (!lower || lower.length < 4) return true;
  if (lower.includes('${') || lower.includes('{{') || /^<[^>]+>$/.test(lower)) return true;
  if (/^(.)\1{7,}$/.test(lower)) return true;
  if (/^(?:0+|1+|x+|a+|\*+|_+|-+)$/i.test(lower)) return true;
  if (PLACEHOLDER_TERMS.some((term) => lower.includes(term))) return true;
  return false;
}

function hasReasonableEntropy(value, minUnique = 6) {
  const clean = String(value || '').trim();
  if (!clean) return false;
  return new Set(clean).size >= minUnique;
}

const KNOWN_PREFIXES = [
  'sk-svcacct-', 'sk-admin-', 'sk-proj-', 'sk-ant-api03-', 'sk-ant-admin01-', 'sk-ant-',
  'github_pat_', 'sb_publishable_', 'sb_secret_',
  'sk_live_', 'sk_test_', 'rk_live_', 'rk_test_', 'pk_live_', 'pk_test_',
  'whsec_', 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_',
  'xoxb-', 'xoxp-', 'xoxa-', 'xoxr-', 'xoxs-',
  'AKIA', 'ASIA', 'AIza', 're_', 'SG.', 'sk-'
];

/**
 * Redacts a discovered credential so the full secret is never returned, logged, or stored.
 */
export function maskSecret(rawValue, ruleId = '') {
  const raw = String(rawValue || '').trim();
  if (!raw) return '************';

  if (raw.includes('PRIVATE KEY-----')) {
    const headerMatch = /^(-----BEGIN [A-Z0-9 ]+ PRIVATE KEY-----)/.exec(raw);
    return `${headerMatch ? headerMatch[1] : '-----BEGIN PRIVATE KEY-----'} [REDACTED]`;
  }

  if (ruleId === 'database-connection-string' || /^(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver):\/\//i.test(raw)) {
    return raw.replace(/^([a-z0-9+.-]+:\/\/)([^:@/\s]+):([^@/\s]+)@/i, '$1****:****@');
  }

  if (raw.startsWith('https://hooks.slack.com/services/')) {
    const parts = raw.split('/');
    const tail = parts[parts.length - 1] || '';
    const last4 = tail.length > 6 ? tail.slice(-4) : '';
    return `https://hooks.slack.com/services/T****/B****/************${last4}`;
  }

  if (/^eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}$/.test(raw)) {
    return `${raw.slice(0, 10)}...************.${raw.slice(-4)}`;
  }

  for (const prefix of KNOWN_PREFIXES) {
    if (raw.startsWith(prefix)) {
      const rest = raw.slice(prefix.length);
      if (rest.length <= 6) return `${prefix}************`;
      return `${prefix}************${rest.slice(-4)}`;
    }
  }

  if (raw.length <= 8) return '********';
  if (raw.length <= 14) return `${raw.slice(0, 2)}********${raw.slice(-2)}`;
  return `${raw.slice(0, 4)}************${raw.slice(-4)}`;
}

function decodeBase64UrlJson(segment) {
  try {
    const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (segment.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const jsonText = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
    const parsed = JSON.parse(jsonText);
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

function inspectJwtToken(rawToken) {
  const parts = String(rawToken || '').split('.');
  if (parts.length !== 3) return null;
  const header = decodeBase64UrlJson(parts[0]);
  const payload = decodeBase64UrlJson(parts[1]);
  if (!header || !payload) return null;
  return { header, payload };
}

function isFrontendEnvVarContext(text, index) {
  const before = text.slice(Math.max(0, index - 90), index);
  const match = /\b((?:VITE|NEXT_PUBLIC|REACT_APP|PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]+)\s*[:=]\s*['"`]?$/i.exec(before);
  return match ? match[1] : '';
}

function hasFirebaseClientContext(text, index) {
  const windowText = text.slice(Math.max(0, index - 240), Math.min(text.length, index + 260));
  return /\b(?:firebaseConfig|authDomain|messagingSenderId|measurementId|storageBucket|VITE_FIREBASE_API_KEY|NEXT_PUBLIC_FIREBASE_API_KEY)\b/i.test(windowText);
}

function hasSensitiveGoogleContext(text, index) {
  const windowText = text.slice(Math.max(0, index - 140), Math.min(text.length, index + 80));
  return /\b(?:FIREBASE_SERVER_KEY|FCM_SERVER_KEY|GEMINI_API_KEY|GOOGLE_AI_KEY|GOOGLE_CLOUD_API_KEY|SERVER_API_KEY|ADMIN_API_KEY)\b/i.test(windowText);
}

function hasAwsSecretContext(text, index) {
  const before = text.slice(Math.max(0, index - 160), index);
  const nearby = text.slice(Math.max(0, index - 350), Math.min(text.length, index + 350));
  const explicitName = /\b(?:aws_secret_access_key|secret_access_key|secretAccessKey|AWS_SECRET_KEY|AWS_SECRET)\b/i.test(before);
  const pairedAccessKey = /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/.test(nearby);
  return { explicitName, pairedAccessKey };
}

function looksLikeResendKey(matchText, text, index) {
  if (!/^re_[A-Za-z0-9_]{20,}$/.test(matchText)) return false;
  const body = matchText.slice(3);
  const hasDigit = /\d/.test(body);
  const hasMixedCase = /[A-Z]/.test(body) && /[a-z]/.test(body);
  const windowText = text.slice(Math.max(0, index - 120), Math.min(text.length, index + 60));
  const hasResendContext = /\b(?:resend|RESEND_API_KEY|mail|email)\b/i.test(windowText);
  if (!hasDigit && !hasMixedCase && !hasResendContext) return false;
  return hasReasonableEntropy(body, 8);
}

/**
 * Extensible provider rule registry. Add additional providers by appending rule objects.
 */
export const SECRET_RULES = [
  {
    id: 'openai-project-secret',
    provider: 'OpenAI',
    title: 'Potential OpenAI project/service secret key exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b(sk-(?:proj|admin|svcacct)-[A-Za-z0-9_-]{20,})\b/g,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 8),
    explanation: 'An OpenAI project, admin, or service-account secret key pattern was found in publicly served frontend code.',
    recommendation: 'Revoke and rotate the OpenAI key immediately. Move all OpenAI API requests to a protected backend or serverless proxy.'
  },
  {
    id: 'openai-legacy-secret',
    provider: 'OpenAI',
    title: 'Potential OpenAI API secret key exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b(sk-(?:[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}|[A-Za-z0-9_-]{40,64}))\b/g,
    validate: (val) => {
      if (val.startsWith('sk-ant-') || val.startsWith('sk-proj-') || val.startsWith('sk-admin-') || val.startsWith('sk-svcacct-') || val.startsWith('sk-or-')) {
        return false;
      }
      return !isPlaceholderValue(val) && hasReasonableEntropy(val, 10) && (val.includes('T3BlbkFJ') || (/[A-Z]/.test(val) && /\d/.test(val)));
    },
    explanation: 'A legacy OpenAI API key pattern was detected in a publicly accessible JavaScript file.',
    recommendation: 'Rotate this key in your OpenAI dashboard and move LLM requests to a server-side endpoint.'
  },
  {
    id: 'anthropic-api-key',
    provider: 'Anthropic',
    title: 'Potential Anthropic API secret key exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b(sk-ant-(?:api\d{2}|admin\d{2}|[a-z0-9]{2,8})-[A-Za-z0-9_-]{20,})\b/g,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 8),
    explanation: 'An Anthropic secret API key pattern was discovered in client-side code, allowing unauthorized API usage if active.',
    recommendation: 'Revoke the key in the Anthropic Console, issue a replacement key, and store it strictly on the backend.'
  },
  {
    id: 'stripe-live-secret',
    provider: 'Stripe',
    title: 'Potential Stripe live secret key exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b((?:sk|rk)_live_[0-9A-Za-z]{16,})\b/g,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 8),
    explanation: 'A Stripe live secret or restricted API key pattern was detected in frontend JavaScript.',
    recommendation: 'Revoke or rotate the Stripe secret key immediately. Keep only publishable keys (pk_live_*) in frontend bundles.'
  },
  {
    id: 'stripe-test-secret',
    provider: 'Stripe',
    title: 'Potential Stripe test secret key exposed',
    classification: 'confirmed_secret',
    severity: 'Medium',
    confidence: 'High',
    pattern: /\b((?:sk|rk)_test_[0-9A-Za-z]{16,})\b/g,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 8),
    explanation: 'A Stripe test-mode secret or restricted key pattern was embedded in public client code.',
    recommendation: 'Rotate the test key and ensure payment APIs run exclusively on a server backend.'
  },
  {
    id: 'stripe-webhook-secret',
    provider: 'Stripe',
    title: 'Potential Stripe webhook signing secret exposed',
    classification: 'confirmed_secret',
    severity: 'High',
    confidence: 'High',
    pattern: /\b(whsec_[0-9A-Za-z]{20,})\b/g,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 8),
    explanation: 'A Stripe webhook signing secret was detected in client-side JavaScript. Attackers could forge webhook signatures if active.',
    recommendation: 'Roll the webhook endpoint secret in Stripe and keep webhook verification strictly on your backend.'
  },
  {
    id: 'stripe-publishable-key',
    provider: 'Stripe',
    title: 'Stripe publishable key observed (public client key)',
    classification: 'informational',
    severity: 'Informational',
    confidence: 'High',
    pattern: /\b(pk_(?:live|test)_[0-9A-Za-z]{16,})\b/g,
    validate: (val) => !isPlaceholderValue(val),
    explanation: 'Stripe publishable keys (pk_live_*/pk_test_*) are intentionally designed for frontend Stripe.js integrations and are not secret credentials.',
    recommendation: 'No secret rotation needed for publishable keys. Ensure secret keys (sk_*) and webhook secrets (whsec_*) never appear in client bundles.'
  },
  {
    id: 'supabase-jwt-key',
    provider: 'Supabase',
    title: 'Supabase JWT key inspection',
    classification: 'dynamic',
    severity: 'Informational',
    confidence: 'High',
    pattern: /\b(eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{8,})\b/g,
    evaluate(matchText) {
      const decoded = inspectJwtToken(matchText);
      if (!decoded) return null;
      const { payload } = decoded;
      const isSupabase = String(payload.iss || '').toLowerCase().includes('supabase') || typeof payload.role === 'string';
      if (!isSupabase) return null;

      const role = String(payload.role || '').toLowerCase();
      if (role === 'service_role' || role === 'supabase_admin') {
        return {
          ruleId: 'supabase-service-role-jwt',
          provider: 'Supabase',
          title: 'Supabase privileged service_role JWT exposed in frontend bundle',
          classification: 'confirmed_secret',
          severity: 'Critical',
          confidence: 'High',
          explanation: `A Supabase JWT with role="${role}" was found in frontend JavaScript. Service-role tokens bypass Row Level Security (RLS) and grant full database privileges.`,
          recommendation: 'Regenerate your Supabase service_role secret immediately, remove it from frontend environment variables (including VITE_*), and move privileged operations to Edge Functions or a backend server.'
        };
      }
      if (role === 'anon' || role === 'authenticated') {
        return {
          ruleId: 'supabase-anon-jwt',
          provider: 'Supabase',
          title: `Supabase public ${role} JWT detected (client-facing key)`,
          classification: 'informational',
          severity: 'Informational',
          confidence: 'High',
          explanation: `A Supabase "${role}" JWT was detected. Supabase anon keys are intentionally embedded in client apps and rely on Row Level Security (RLS) policies for data protection.`,
          recommendation: 'Keep strict PostgreSQL Row Level Security (RLS) enabled on all tables and verify service_role keys are never shipped to the client.'
        };
      }
      return null;
    }
  },
  {
    id: 'supabase-secret-key',
    provider: 'Supabase',
    title: 'Potential Supabase secret API key exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b(sb_secret_[A-Za-z0-9_-]{20,})\b/g,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 8),
    explanation: 'A Supabase sb_secret_* key was detected in publicly accessible frontend JavaScript. This privileged key bypasses RLS.',
    recommendation: 'Revoke and rotate the Supabase secret key immediately and move all privileged operations to a backend service.'
  },
  {
    id: 'supabase-publishable-key',
    provider: 'Supabase',
    title: 'Supabase publishable key observed (public client key)',
    classification: 'informational',
    severity: 'Informational',
    confidence: 'High',
    pattern: /\b(sb_publishable_[A-Za-z0-9_-]{16,})\b/g,
    validate: (val) => !isPlaceholderValue(val),
    explanation: 'A Supabase sb_publishable_* key is designed to be public in frontend apps when protected by Row Level Security (RLS).',
    recommendation: 'Confirm Row Level Security (RLS) is enforced across all Supabase tables and storage buckets.'
  },
  {
    id: 'supabase-service-role-var',
    provider: 'Supabase',
    title: 'Potential Supabase service-role credential assignment',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b(?:VITE_)?(?:SUPABASE_SERVICE_ROLE_KEY|SERVICE_ROLE_KEY|service_role_key|serviceRoleKey)\b\s*[:=]\s*(['"`])([^'"`\s\n\\]{16,})\1/g,
    captureGroup: 2,
    validate: (val) => !isPlaceholderValue(val) && !val.startsWith('eyJ'),
    explanation: 'A variable named for a Supabase service-role key contains a non-placeholder credential value in frontend code.',
    recommendation: 'Remove any service-role variables from client builds (never prefix privileged secrets with VITE_ or NEXT_PUBLIC_) and rotate the credential.'
  },
  {
    id: 'github-token',
    provider: 'GitHub',
    title: 'Potential GitHub personal access or app token exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b/g,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 8),
    explanation: 'A GitHub access token pattern was found in client-side JavaScript, potentially exposing repositories or API permissions.',
    recommendation: 'Revoke the token in GitHub Settings -> Developer settings immediately and rotate any impacted integrations.'
  },
  {
    id: 'aws-access-key-id',
    provider: 'AWS',
    title: 'AWS Access Key ID observed (not a secret by itself)',
    classification: 'sensitive_config',
    severity: 'Medium',
    confidence: 'High',
    pattern: /\b((?:AKIA|ASIA)[0-9A-Z]{16})\b/g,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 6),
    explanation: 'An AWS IAM or STS access key identifier (AKIA*/ASIA*) was found in frontend JavaScript. The identifier alone cannot authenticate requests, but it can help attackers target exposed key pairs.',
    recommendation: 'Check the matching frontend code and deployment history for a paired secret access key. If a pair was exposed, deactivate and rotate it and move AWS operations to backend IAM roles.'
  },
  {
    id: 'aws-secret-access-key',
    provider: 'AWS',
    title: 'Potential AWS Secret Access Key exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /['"`]([A-Za-z0-9/+=]{40})['"`]/g,
    captureGroup: 1,
    evaluate(matchText, text, index) {
      if (isPlaceholderValue(matchText) || !hasReasonableEntropy(matchText, 12)) return null;
      if (!/[A-Z]/.test(matchText) || !/[a-z]/.test(matchText) || !/\d/.test(matchText)) return null;
      const { explicitName, pairedAccessKey } = hasAwsSecretContext(text, index);
      if (!explicitName && !(pairedAccessKey && /[+/=]/.test(matchText))) return null;
      return {
        ruleId: 'aws-secret-access-key',
        provider: 'AWS',
        title: 'Potential AWS Secret Access Key paired with AWS credentials',
        classification: 'confirmed_secret',
        severity: 'Critical',
        confidence: explicitName ? 'High' : 'Medium',
        explanation: 'A 40-character AWS secret access key pattern appeared alongside AWS credential context in client-side JavaScript.',
        recommendation: 'Deactivate and rotate the IAM access key pair immediately and migrate AWS operations to backend IAM roles.'
      };
    }
  },
  {
    id: 'resend-api-key',
    provider: 'Resend',
    title: 'Potential Resend API key exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b(re_[A-Za-z0-9_]{20,})\b/g,
    validate: (val, text, index) => !isPlaceholderValue(val) && looksLikeResendKey(val, text, index),
    explanation: 'A Resend transactional email API key pattern was discovered in publicly served frontend code.',
    recommendation: 'Revoke this key in the Resend dashboard and invoke Resend APIs strictly from a server-side worker or backend.'
  },
  {
    id: 'sendgrid-api-key',
    provider: 'SendGrid',
    title: 'Potential SendGrid API key exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b(SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,})\b/g,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 10),
    explanation: 'A SendGrid API key pattern was discovered in frontend JavaScript.',
    recommendation: 'Delete and rotate the SendGrid API key immediately and send emails exclusively from your backend.'
  },
  {
    id: 'slack-token',
    provider: 'Slack',
    title: 'Potential Slack API token exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b(xox[bpaors]-[0-9]{8,}-[0-9A-Za-z-]{10,})\b/g,
    validate: (val) => !isPlaceholderValue(val),
    explanation: 'A Slack workspace or bot token pattern was found in public frontend code.',
    recommendation: 'Revoke the Slack token from your Slack App OAuth & Permissions panel and move Slack API requests server-side.'
  },
  {
    id: 'slack-webhook',
    provider: 'Slack',
    title: 'Potential Slack incoming webhook URL exposed',
    classification: 'sensitive_config',
    severity: 'High',
    confidence: 'High',
    pattern: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]{6,}\/B[A-Z0-9]{6,}\/[A-Za-z0-9]{16,})/g,
    validate: (val) => !isPlaceholderValue(val),
    explanation: 'A Slack incoming webhook URL was embedded in client JavaScript, allowing third parties to post messages to the connected channel.',
    recommendation: 'Regenerate the Slack webhook URL and trigger Slack notifications from a backend endpoint instead of browser code.'
  },
  {
    id: 'firebase-service-account',
    provider: 'Firebase / GCP',
    title: 'Potential Firebase / GCP service account private key exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /("type"\s*:\s*"service_account"[\s\S]{0,400}?"private_key_id"\s*:\s*"[a-f0-9]{16,}")/g,
    validate: () => true,
    explanation: 'A Firebase/Google Cloud service account JSON structure was detected inside client-side code.',
    recommendation: 'Revoke the service account key in Google Cloud IAM immediately and never bundle admin SDK credentials into frontend builds.'
  },
  {
    id: 'private-key-pem',
    provider: 'Cryptographic Key',
    title: 'Private key PEM header detected in frontend asset',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{0,160})/g,
    validate: (val) => !val.toLowerCase().includes('example'),
    explanation: 'A PEM-encoded private key block was found in a publicly served frontend file.',
    recommendation: 'Revoke and replace the compromised key pair immediately and remove all private keys from client build inputs.'
  },
  {
    id: 'google-firebase-api-key',
    provider: 'Firebase / Google',
    title: 'Google / Firebase API key inspection',
    classification: 'dynamic',
    severity: 'Informational',
    confidence: 'High',
    pattern: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    evaluate(matchText, text, index) {
      if (isPlaceholderValue(matchText)) return null;
      if (hasSensitiveGoogleContext(text, index)) {
        return {
          ruleId: 'google-sensitive-api-key',
          provider: 'Google Cloud / AI',
          title: 'Potentially privileged Google / Gemini / FCM key in frontend code',
          classification: 'sensitive_config',
          severity: 'High',
          confidence: 'Medium',
          explanation: 'A Google API key (AIza*) appeared in a variable context associated with Gemini, Cloud AI, or FCM server keys.',
          recommendation: 'Verify API key restrictions in Google Cloud Console and move Gemini/server API calls behind a backend proxy.'
        };
      }
      if (hasFirebaseClientContext(text, index)) {
        return {
          ruleId: 'firebase-public-client-key',
          provider: 'Firebase',
          title: 'Firebase client API key observed (public browser configuration)',
          classification: 'informational',
          severity: 'Informational',
          confidence: 'High',
          explanation: 'Firebase browser API keys (AIza*) in firebaseConfig are intentionally public identifiers for Firebase client SDKs, not standalone database secrets.',
          recommendation: 'Ensure Firebase Security Rules (Firestore/Storage/RTDB), App Check, and HTTP referrer API restrictions are properly configured.'
        };
      }
      return {
        ruleId: 'google-browser-api-key',
        provider: 'Google API',
        title: 'Google API key observed in frontend bundle',
        classification: 'sensitive_config',
        severity: 'Low',
        confidence: 'Medium',
        explanation: 'A Google API key (AIza*) is present in client-side code. Depending on enabled APIs and referrer restrictions, it may be intentionally public or overly permissive.',
        recommendation: 'Confirm HTTP referrer restrictions and API allowlists in Google Cloud Console so only intended client APIs (such as Maps or Firebase Auth) are permitted.'
      };
    }
  },
  {
    id: 'database-connection-string',
    provider: 'Database Credential',
    title: 'Database connection string with embedded credentials exposed',
    classification: 'confirmed_secret',
    severity: 'Critical',
    confidence: 'High',
    pattern: /\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver):\/\/[^\s'"`<>\\]{2,64}:[^\s'"`<>\\]{3,128}@[a-zA-Z0-9.-]+(?::\d+)?(?:\/[^\s'"`<>\\]*)?)/gi,
    validate: (val) => {
      if (isPlaceholderValue(val)) return false;
      return !/user(?:name)?:pass(?:word)?@/i.test(val);
    },
    explanation: 'A database URI containing embedded username and password credentials was found in frontend JavaScript.',
    recommendation: 'Rotate the database password immediately, block direct public database access if unnecessary, and keep connection strings strictly server-side.'
  },
  {
    id: 'generic-bearer-token',
    provider: 'Bearer Token',
    title: 'Potential hardcoded Bearer authorization token',
    classification: 'sensitive_config',
    severity: 'High',
    confidence: 'Medium',
    pattern: /(?:Authorization|authorization)\s*[:=]\s*['"`]Bearer\s+([A-Za-z0-9._~+/-]{20,}=*)['"`]/g,
    captureGroup: 1,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 8),
    explanation: 'A static Bearer token literal was found inside an Authorization header configuration in client-side code.',
    recommendation: 'Replace hardcoded Bearer tokens with short-lived per-user session tokens obtained through secure login or backend proxies.'
  },
  {
    id: 'sensitive-secret-var-assignment',
    provider: 'Application Secret',
    title: 'Potentially sensitive secret/credential variable in frontend code',
    classification: 'sensitive_config',
    severity: 'High',
    confidence: 'Medium',
    pattern: /\b([A-Z0-9_]*(?:JWT_SECRET|SESSION_SECRET|AUTH_SECRET|COOKIE_SECRET|ENCRYPTION_KEY|SIGNING_SECRET|WEBHOOK_SECRET|MASTER_KEY|CLIENT_SECRET|PRIVATE_ACCESS_TOKEN|DB_PASSWORD|DATABASE_PASSWORD|SMTP_PASSWORD|MAIL_PASSWORD|ADMIN_PASSWORD|API_SECRET|SECRET_KEY))\b\s*[:=]\s*(['"`])([^'"`\s\n\\]{10,160})\2/g,
    captureGroup: 3,
    validate: (val, text, index) => {
      if (isPlaceholderValue(val) || !hasReasonableEntropy(val, 6)) return false;
      const envVar = isFrontendEnvVarContext(text, index);
      // Do not falsely flag public URLs or publishable keys even if variable name includes KEY/API
      if (envVar && /^(?:https?:\/\/|pk_(?:live|test)_|sb_publishable_)/i.test(val)) return false;
      return true;
    },
    explanation: 'A credential-named configuration variable with a static literal value was discovered in publicly served JavaScript.',
    recommendation: 'Move secret keys and signing/database credentials out of browser bundles into server-side environment secrets, and rotate the exposed value.'
  },
  {
    id: 'hardcoded-password-assignment',
    provider: 'Hardcoded Credential',
    title: 'Potential hardcoded password credential in frontend bundle',
    classification: 'sensitive_config',
    severity: 'Medium',
    confidence: 'Low',
    pattern: /\b(adminPassword|dbPassword|smtpPassword|defaultPassword|masterPassword|rootPassword|secretPassword|apiPassword)\b\s*[:=]\s*(['"`])([^'"`\s\n\\]{8,80})\2/gi,
    captureGroup: 3,
    validate: (val) => !isPlaceholderValue(val) && hasReasonableEntropy(val, 6),
    explanation: 'A static password literal was assigned to a credential variable in frontend JavaScript.',
    recommendation: 'Remove hardcoded credentials from client code, rotate the password if active, and handle authentication on the backend.'
  }
];

const SEVERITY_RANK = { Critical: 4, High: 3, Medium: 2, Low: 1, Informational: 0 };

/**
 * Scans a single text asset (JS bundle or inline script) for secrets/keys/configs.
 * Never returns raw secrets—every finding carries strictly redacted evidence.
 */
export function scanTextForSecrets(content, sourceFile = 'bundle.js', options = {}) {
  const text = String(content || '');
  if (!text) return [];

  const rules = options.rules || SECRET_RULES;
  const lineStarts = options.lineStarts || buildLineIndex(text);
  const findings = [];
  const seenDedup = new Set();

  for (const rule of rules) {
    const regex = new RegExp(rule.pattern.source, rule.pattern.flags);
    let matchesThisRule = 0;

    for (const match of text.matchAll(regex)) {
      if (matchesThisRule >= 35) break;
      const groupIdx = rule.captureGroup ?? 1;
      const rawValue = String(match[groupIdx] ?? match[0] ?? '').trim();
      if (!rawValue) continue;

      const index = match.index ?? 0;
      let resolvedMeta = null;

      if (typeof rule.evaluate === 'function') {
        resolvedMeta = rule.evaluate(rawValue, text, index);
        if (!resolvedMeta) continue;
      } else {
        if (typeof rule.validate === 'function' && !rule.validate(rawValue, text, index)) continue;
        resolvedMeta = {
          ruleId: rule.id,
          provider: rule.provider,
          title: rule.title,
          classification: rule.classification,
          severity: rule.severity,
          confidence: rule.confidence,
          explanation: rule.explanation,
          recommendation: rule.recommendation
        };
      }

      const maskedEvidence = maskSecret(rawValue, resolvedMeta.ruleId);
      const dedupeKey = `${resolvedMeta.ruleId}|${sourceFile}|${maskedEvidence}`;
      if (seenDedup.has(dedupeKey)) continue;
      seenDedup.add(dedupeKey);

      matchesThisRule += 1;
      const line = getLineFromIndex(lineStarts, index);
      const envVar = isFrontendEnvVarContext(text, index);

      findings.push({
        id: `${resolvedMeta.ruleId}-${findings.length + 1}`,
        ruleId: resolvedMeta.ruleId,
        provider: resolvedMeta.provider,
        title: resolvedMeta.title,
        classification: resolvedMeta.classification,
        severity: resolvedMeta.severity,
        confidence: resolvedMeta.confidence,
        file: sourceFile,
        line,
        offset: index,
        configVariable: envVar || null,
        maskedEvidence,
        explanation: resolvedMeta.explanation,
        recommendation: resolvedMeta.recommendation
      });
    }
  }

  return findings;
}

function getAttr(tag, attrName) {
  const regex = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, 'i');
  const match = regex.exec(tag);
  return (match?.[1] ?? match?.[2] ?? match?.[3] ?? '').trim();
}

function displayPath(url) {
  try {
    const parsed = new URL(url);
    return displayUrl(url).slice(parsed.origin.length) || '/';
  } catch {
    return '/';
  }
}

/**
 * Extracts script URLs, modulepreload references, and inline script blocks from HTML
 * without executing any code.
 */
export function discoverAssetsFromHtml(html, baseUrl) {
  const text = String(html || '');
  const base = new URL(baseUrl);
  const externalCandidates = new Map();
  const seenAssetUrls = new Set();
  const inlineScripts = [];
  let omittedAssets = 0;
  let omittedInlineScripts = 0;
  let discoveredAssetCount = 0;
  let discoveredInlineCount = 0;

  const addUrl = (rawRef, scriptType) => {
    if (!rawRef || rawRef.startsWith('data:') || rawRef.startsWith('blob:') || rawRef.startsWith('javascript:')) return;
    try {
      const resolved = new URL(rawRef, base);
      if (!['http:', 'https:'].includes(resolved.protocol)) return;
      if (resolved.username || resolved.password) return;
      resolved.hash = '';
      if (seenAssetUrls.has(resolved.href)) return;
      seenAssetUrls.add(resolved.href);
      discoveredAssetCount = seenAssetUrls.size;
      if (externalCandidates.size >= SECRET_SCAN_LIMITS.MAX_ASSET_CANDIDATES) {
        omittedAssets += 1;
        return;
      }
      if (!externalCandidates.has(resolved.href)) {
        externalCandidates.set(resolved.href, {
          url: resolved.href,
          path: displayPath(resolved.href),
          origin: resolved.origin,
          sameOrigin: resolved.origin === base.origin,
          scriptType,
          depth: 0
        });
      }
    } catch {
      // Ignore malformed script URLs.
    }
  };

  // 1. <script ...> tags (src + inline blocks)
  const scriptTagRegex = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let inlineIdx = 0;
  for (const match of text.matchAll(scriptTagRegex)) {
    const attrs = match[1] || '';
    const body = match[2] || '';
    const src = getAttr(attrs, 'src');
    const type = (getAttr(attrs, 'type') || 'classic').toLowerCase();

    if (src) {
      addUrl(src, type === 'module' ? 'module' : 'script');
    } else if (body.trim()) {
      inlineIdx += 1;
      // Inspect JS inline scripts and Next.js __NEXT_DATA__ JSON; skip pure schema.org ld+json
      if (type !== 'application/ld+json') {
        discoveredInlineCount += 1;
        if (inlineScripts.length >= SECRET_SCAN_LIMITS.MAX_INLINE_SCRIPTS) {
          omittedInlineScripts += 1;
          continue;
        }
        inlineScripts.push({
          sourceFile: `${base.pathname === '/' ? 'index.html' : base.pathname} (inline #${inlineIdx})`,
          content: body
        });
      }
    }
  }

  // 2. <link rel="modulepreload" ...> and <link rel="preload" as="script" ...>
  const linkTagRegex = /<link\b([^>]*)>/gi;
  for (const match of text.matchAll(linkTagRegex)) {
    const attrs = match[1] || '';
    const rel = getAttr(attrs, 'rel').toLowerCase().split(/\s+/);
    const asAttr = getAttr(attrs, 'as').toLowerCase();
    const href = getAttr(attrs, 'href');
    if (!href) continue;

    if (rel.includes('modulepreload') || (rel.includes('preload') && asAttr === 'script')) {
      addUrl(href, rel.includes('modulepreload') ? 'modulepreload' : 'preload-script');
    }
  }

  return {
    assets: [...externalCandidates.values()],
    inlineScripts,
    discoveredAssetCount,
    discoveredInlineCount,
    omittedAssets,
    omittedInlineScripts
  };
}

/**
 * Extracts depth-1 statically referenced JS chunk/module imports inside a fetched bundle.
 */
export function discoverStaticJsDependencies(bundleText, bundleUrl, targetOrigin) {
  const text = String(bundleText || '');
  const base = new URL(bundleUrl);
  const discovered = new Set();

  const patterns = [
    /\bimport\s*(?:[^'"`\n;]{1,120}\s+from\s+)?['"]((?:\.{1,2}|\/)[^'"`\s<>\\]{1,180}\.m?js(?:\?[^'"`\s<>\\]*)?)['"]/g,
    /\bimport\s*\(\s*['"]((?:\.{1,2}|\/)[^'"`\s<>\\]{1,180}\.m?js(?:\?[^'"`\s<>\\]*)?)['"]\s*\)/g,
    /['"]((?:\/|\.\.?\/)?(?:assets|chunks|static|_next\/static)\/[A-Za-z0-9._/-]{1,160}\.m?js)['"]/g
  ];

  for (const regex of patterns) {
    for (const match of text.matchAll(regex)) {
      const ref = match[1];
      if (!ref) continue;
      try {
        const useRoot = !ref.startsWith('.') && !ref.startsWith('/');
        const resolved = new URL(ref, useRoot ? `${targetOrigin}/` : base);
        if (resolved.origin === targetOrigin && ['http:', 'https:'].includes(resolved.protocol)) {
          discovered.add(resolved.href);
        }
      } catch {
        // Ignore unresolvable fragments.
      }
      if (discovered.size >= 24) return [...discovered];
    }
  }

  return [...discovered];
}

function formatOutcome(outcome) {
  switch (outcome) {
    case 'potential_credentials_detected':
      return 'Potential credentials detected';
    case 'api_endpoints_discovered':
      return 'API endpoints discovered';
    case 'partial_inspection':
      return 'Partial inspection';
    case 'bundles_unavailable':
      return 'JavaScript bundles unavailable';
    case 'scan_interrupted':
      return 'Scan interrupted';
    case 'resource_limits_reached':
      return 'Resource limits reached';
    default:
      return 'No potential secrets detected';
  }
}

async function runPool(items, concurrency, workerFn) {
  let cursor = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (cursor < items.length) {
      const currentIndex = cursor;
      cursor += 1;
      await workerFn(items[currentIndex], currentIndex);
    }
  });
  await Promise.all(runners);
}

function buildSecurityRecommendations({ findings, apiInventory, targetHost }) {
  const recommendations = [];
  const confirmed = findings.filter((f) => f.classification === 'confirmed_secret');
  const sensitive = findings.filter((f) => f.classification === 'sensitive_config');

  if (confirmed.length > 0) {
    recommendations.push({
      id: 'rotate-exposed-secrets',
      priority: 'Critical',
      title: 'Revoke and rotate potentially exposed credentials',
      detail: `${confirmed.length} confirmed-pattern credential(s) were detected in publicly readable frontend assets for ${targetHost}. Rotate affected tokens immediately and migrate privileged calls to a backend service or edge proxy.`
    });
  }

  if (sensitive.length > 0) {
    recommendations.push({
      id: 'review-sensitive-configs',
      priority: 'High',
      title: 'Audit sensitive frontend configuration variables',
      detail: 'Move privileged secrets out of VITE_* / NEXT_PUBLIC_* / REACT_APP_* client environment variables. Only publishable identifiers belong in browser builds.'
    });
  }

  if (apiInventory.endpoints.length > 0) {
    recommendations.push({
      id: 'verify-api-authz',
      priority: 'Informational',
      title: 'Verify server-side authentication and rate limiting on discovered API endpoints',
      detail: `Discovering ${apiInventory.endpoints.length} public API reference(s) does not mean they are vulnerable. Confirm each endpoint enforces server-side authorization, Row Level Security (if using Supabase/Firebase), CORS allowlists, and rate limiting.`
    });
  }

  recommendations.push({
    id: 'harden-ci-secret-scanning',
    priority: 'Recommended',
    title: 'Add automated pre-commit and CI secret scanning',
    detail: 'Prevent future client-bundle leaks by scanning pull requests and build outputs (dist/) before publishing to GitHub Pages, Vercel, Netlify, or Cloudflare.'
  });

  return recommendations;
}

/**
 * Executes a passive, SSRF-protected, bounded Pro scan of public same-origin HTML & JS bundles.
 */
export async function executeSecretScan({ url: rawUrl, authorized, limits = SECRET_SCAN_LIMITS }) {
  if (authorized !== true) {
    throw new Error('Confirm that you own this website or are authorized to assess it.');
  }

  const { host, inputProtocol } = validateTarget(rawUrl);
  const startedAt = Date.now();
  const startUrl = `${inputProtocol}//${host}/`;
  const deadline = startedAt + limits.SCAN_BUDGET_MS;

  let htmlDoc;
  try {
    htmlDoc = await safeFetchDocument(startUrl, {
      originalHost: host,
      maxBytes: limits.MAX_HTML_BYTES,
      timeoutMs: REQUEST_TIMEOUT_MS,
      accept: 'text/html,application/xhtml+xml;q=0.9,*/*;q=0.8'
    });
  } catch (error) {
    const message = error instanceof Error ? error.message : 'Unable to reach target website.';
    if (/non-public address|does not currently resolve/i.test(message)) {
      throw new Error(message);
    }
    htmlDoc = { ok: false, reason: error?.name === 'TimeoutError' ? 'timeout' : 'fetch_error', error: message };
  }

  const inspectedFiles = [];
  const skippedFiles = [];
  const perFileApiResults = [];
  const allFindings = [];
  let totalBundleBytes = 0;
  let resourceLimitsReached = false;
  let scanInterrupted = false;
  let bundleFailures = 0;
  let bundleAttempts = 0;
  let reservedBundleBytes = 0;
  let discoveredStaticDependencyCount = 0;
  let omittedStaticDependencies = 0;

  if (!htmlDoc.ok) {
    return {
      scanId: crypto.randomUUID(),
      host,
      targetUrl: displayUrl(startUrl),
      scannedAt: new Date().toISOString(),
      durationMs: Date.now() - startedAt,
      summary: {
        totalFindings: 0,
        confirmedSecrets: 0,
        sensitiveConfigs: 0,
        criticalCount: 0,
        highCount: 0,
        mediumCount: 0,
        lowCount: 0,
        informationalKeyCount: 0,
        apiEndpointCount: 0,
        apiBaseUrlCount: 0,
        jsFilesInspected: 0,
        totalAssetsInspected: 0,
        totalAssetsDiscovered: 0,
        scanCoveragePercent: 0,
        outcome: htmlDoc.reason === 'timeout' ? 'scan_interrupted' : 'bundles_unavailable',
        statusLabel: formatOutcome(htmlDoc.reason === 'timeout' ? 'scan_interrupted' : 'bundles_unavailable')
      },
      findings: [],
      apiInventory: buildApiInventory([]),
      recommendations: buildSecurityRecommendations({ findings: [], apiInventory: { endpoints: [] }, targetHost: host }),
      coverage: {
        htmlUrl: displayUrl(startUrl),
        htmlStatus: htmlDoc.status || null,
        htmlBytes: 0,
        inspectedFiles: [],
        skippedFiles: [{ url: startUrl, path: '/', reason: htmlDoc.error || 'Homepage HTML unavailable' }],
        limitations: [
          'Homepage HTML could not be retrieved within safety limits, so JavaScript bundles could not be discovered.',
          'Automated scanning inspects passive public assets only and cannot guarantee discovery of every credential.'
        ]
      }
    };
  }

  const targetOrigin = htmlDoc.origin || new URL(htmlDoc.finalUrl).origin;
  const htmlPath = displayPath(htmlDoc.finalUrl);

  inspectedFiles.push({
    url: displayUrl(htmlDoc.finalUrl),
    path: htmlPath,
    bytes: htmlDoc.bytes,
    status: htmlDoc.status,
    scriptType: 'html-document'
  });

  const { assets, inlineScripts, discoveredAssetCount, discoveredInlineCount, omittedAssets, omittedInlineScripts } = discoverAssetsFromHtml(htmlDoc.text, htmlDoc.finalUrl);

  // Inspect inline <script> blocks from HTML without executing them
  for (const inline of inlineScripts) {
    const lineStarts = buildLineIndex(inline.content);
    inspectedFiles.push({
      url: displayUrl(htmlDoc.finalUrl),
      path: inline.sourceFile,
      bytes: new TextEncoder().encode(inline.content).byteLength,
      status: htmlDoc.status,
      scriptType: 'inline-script'
    });
    perFileApiResults.push(discoverApiEndpointsInText(inline.content, inline.sourceFile, { lineStarts }));
    allFindings.push(...scanTextForSecrets(inline.content, inline.sourceFile, { lineStarts }));
  }

  const sameOriginQueue = [];
  const queuedUrls = new Set();

  for (const asset of assets) {
    if (!asset.sameOrigin) {
      skippedFiles.push({
        url: displayUrl(asset.url),
        path: asset.path,
        reason: 'Third-party origin excluded (same-origin restriction)'
      });
      continue;
    }
    if (!queuedUrls.has(asset.url)) {
      queuedUrls.add(asset.url);
      sameOriginQueue.push(asset);
    }
  }

  const depthOneUrls = [];
  let jsInspectedCount = 0;

  const inspectBundleBatch = async (batch) => {
    await runPool(batch, limits.MAX_CONCURRENT_FETCHES, async (asset) => {
      if (Date.now() >= deadline) {
        scanInterrupted = true;
        skippedFiles.push({ url: displayUrl(asset.url), path: asset.path, reason: 'Scan time budget reached' });
        return;
      }
      if (bundleAttempts >= limits.MAX_BUNDLES) {
        resourceLimitsReached = true;
        skippedFiles.push({ url: displayUrl(asset.url), path: asset.path, reason: `Maximum bundle download count (${limits.MAX_BUNDLES}) reached` });
        return;
      }
      const requestByteLimit = Math.min(
        limits.MAX_SINGLE_BUNDLE_BYTES,
        limits.MAX_TOTAL_BUNDLE_BYTES - totalBundleBytes - reservedBundleBytes
      );
      if (requestByteLimit <= 0) {
        resourceLimitsReached = true;
        skippedFiles.push({ url: displayUrl(asset.url), path: asset.path, reason: 'Total bundle byte budget reached' });
        return;
      }

      bundleAttempts += 1;
      reservedBundleBytes += requestByteLimit;
      let bundleDoc;
      try {
        bundleDoc = await safeFetchDocument(asset.url, {
          originalHost: host,
          allowedOrigin: targetOrigin,
          maxBytes: requestByteLimit,
          timeoutMs: Math.max(1, Math.min(REQUEST_TIMEOUT_MS, deadline - Date.now())),
          accept: 'application/javascript, text/javascript, */*;q=0.5'
        });
      } catch (error) {
        if (Number.isFinite(error?.bytesRead) && error.bytesRead > 0) {
          totalBundleBytes = Math.min(limits.MAX_TOTAL_BUNDLE_BYTES, totalBundleBytes + error.bytesRead);
        }
        if (error?.name === 'TimeoutError') {
          scanInterrupted = true;
          skippedFiles.push({ url: displayUrl(asset.url), path: asset.path, reason: 'Bundle request timed out' });
        } else {
          bundleFailures += 1;
          skippedFiles.push({ url: displayUrl(asset.url), path: asset.path, reason: 'Bundle could not be retrieved within the scan limits.' });
        }
        return;
      } finally {
        reservedBundleBytes -= requestByteLimit;
      }

      if (!bundleDoc.ok) {
        if (bundleDoc.reason === 'timeout') {
          scanInterrupted = true;
        } else if (bundleDoc.reason === 'oversized') {
          resourceLimitsReached = true;
        } else {
          bundleFailures += 1;
        }
        skippedFiles.push({ url: displayUrl(asset.url), path: asset.path, reason: bundleDoc.error || 'Bundle unavailable' });
        return;
      }

      if (bundleDoc.bytes > requestByteLimit || totalBundleBytes + bundleDoc.bytes > limits.MAX_TOTAL_BUNDLE_BYTES) {
        resourceLimitsReached = true;
        skippedFiles.push({ url: displayUrl(asset.url), path: asset.path, reason: 'Total bundle byte budget reached' });
        return;
      }

      totalBundleBytes += bundleDoc.bytes;
      jsInspectedCount += 1;

      const filePath = displayPath(bundleDoc.finalUrl) || asset.path;
      inspectedFiles.push({
        url: displayUrl(bundleDoc.finalUrl),
        path: filePath,
        bytes: bundleDoc.bytes,
        status: bundleDoc.status,
        scriptType: asset.scriptType
      });

      const lineStarts = buildLineIndex(bundleDoc.text);
      perFileApiResults.push(discoverApiEndpointsInText(bundleDoc.text, filePath, { lineStarts }));
      allFindings.push(...scanTextForSecrets(bundleDoc.text, filePath, { lineStarts }));

      if (asset.depth === 0) {
        const deps = discoverStaticJsDependencies(bundleDoc.text, bundleDoc.finalUrl, targetOrigin);
        for (const depUrl of deps) {
          if (!queuedUrls.has(depUrl)) {
            queuedUrls.add(depUrl);
            if (discoveredStaticDependencyCount < limits.MAX_ASSET_CANDIDATES) {
              discoveredStaticDependencyCount += 1;
              depthOneUrls.push({
                url: depUrl,
                path: displayPath(depUrl),
                origin: targetOrigin,
                sameOrigin: true,
                scriptType: 'static-dependency',
                depth: 1
              });
            } else {
              omittedStaticDependencies += 1;
            }
          }
        }
      }
    });
  };

  await inspectBundleBatch(sameOriginQueue);

  if (depthOneUrls.length > 0 && !scanInterrupted && !resourceLimitsReached) {
    await inspectBundleBatch(depthOneUrls);
  } else if (depthOneUrls.length > 0) {
    for (const dep of depthOneUrls.slice(0, 12)) {
      skippedFiles.push({
        url: displayUrl(dep.url),
        path: dep.path,
        reason: scanInterrupted ? 'Scan time budget reached' : 'Resource limit reached before inspecting static dependency'
      });
    }
  }

  const omittedAssetNotes = [];
  if (omittedAssets > 0) {
    resourceLimitsReached = true;
    omittedAssetNotes.push({ url: displayUrl(htmlDoc.finalUrl), path: htmlPath, reason: `${omittedAssets} additional JavaScript references exceeded the asset discovery limit.` });
  }
  if (omittedInlineScripts > 0) {
    resourceLimitsReached = true;
    omittedAssetNotes.push({ url: displayUrl(htmlDoc.finalUrl), path: htmlPath, reason: `${omittedInlineScripts} additional inline scripts exceeded the inspection limit.` });
  }
  if (omittedStaticDependencies > 0) {
    resourceLimitsReached = true;
    omittedAssetNotes.push({ url: displayUrl(htmlDoc.finalUrl), path: htmlPath, reason: `${omittedStaticDependencies} additional static JavaScript dependencies exceeded the discovery limit.` });
  }
  if (omittedAssetNotes.length) skippedFiles.unshift(...omittedAssetNotes);

  // Sort findings by severity & cap list safely
  const sortedFindings = allFindings
    .sort((a, b) => (SEVERITY_RANK[b.severity] ?? 0) - (SEVERITY_RANK[a.severity] ?? 0))
    .slice(0, limits.MAX_FINDINGS)
    .map((item, idx) => ({ ...item, id: `${item.ruleId}-${idx + 1}` }));

  const apiInventory = buildApiInventory(perFileApiResults);
  const confirmedSecrets = sortedFindings.filter((f) => f.classification === 'confirmed_secret').length;
  const sensitiveConfigs = sortedFindings.filter((f) => f.classification === 'sensitive_config').length;
  const actionableFindings = confirmedSecrets + sensitiveConfigs;
  const informationalKeyCount = sortedFindings.filter((f) => f.classification === 'informational').length;

  const sameOriginDiscovered = sameOriginQueue.length + discoveredStaticDependencyCount;
  const totalDiscoveredAssets = 1 + discoveredInlineCount + discoveredAssetCount + discoveredStaticDependencyCount;
  const totalAssetsInspected = inspectedFiles.length;
  const scanCoveragePercent = totalDiscoveredAssets > 0
    ? Math.min(100, Math.round((totalAssetsInspected / totalDiscoveredAssets) * 100))
    : 100;

  let outcome = 'no_secrets_detected';
  if (actionableFindings > 0) {
    outcome = 'potential_credentials_detected';
  } else if (scanInterrupted) {
    outcome = 'scan_interrupted';
  } else if (resourceLimitsReached) {
    outcome = 'resource_limits_reached';
  } else if (sameOriginDiscovered > 0 && jsInspectedCount === 0 && inlineScripts.length === 0) {
    outcome = 'bundles_unavailable';
  } else if (bundleFailures > 0 || skippedFiles.some((item) => item.reason.includes('Third-party origin excluded'))) {
    outcome = 'partial_inspection';
  } else if (apiInventory.endpoints.length > 0) {
    outcome = 'api_endpoints_discovered';
  }

  const recommendations = buildSecurityRecommendations({
    findings: sortedFindings,
    apiInventory,
    targetHost: host
  });

  return {
    scanId: crypto.randomUUID(),
    host,
    targetUrl: displayUrl(htmlDoc.finalUrl),
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    summary: {
      totalFindings: sortedFindings.length,
      confirmedSecrets,
      sensitiveConfigs,
      criticalCount: sortedFindings.filter((f) => f.severity === 'Critical').length,
      highCount: sortedFindings.filter((f) => f.severity === 'High').length,
      mediumCount: sortedFindings.filter((f) => f.severity === 'Medium').length,
      lowCount: sortedFindings.filter((f) => f.severity === 'Low').length,
      informationalKeyCount,
      apiEndpointCount: apiInventory.endpoints.length,
      apiBaseUrlCount: apiInventory.apiBases.length,
      jsFilesInspected: jsInspectedCount + inlineScripts.length,
      totalAssetsInspected,
      totalAssetsDiscovered: totalDiscoveredAssets,
      scanCoveragePercent,
      outcome,
      statusLabel: formatOutcome(outcome)
    },
    findings: sortedFindings,
    apiInventory,
    recommendations,
    coverage: {
      htmlUrl: displayUrl(htmlDoc.finalUrl),
      htmlStatus: htmlDoc.status,
      htmlBytes: htmlDoc.bytes,
      totalBundleBytes,
      inspectedFiles,
      skippedFiles: skippedFiles.slice(0, 40),
      limitations: [
        'Automated scanning checks publicly accessible same-origin HTML and statically referenced JavaScript within bounded size and time limits.',
        `The scan inspects at most ${limits.MAX_BUNDLES} downloaded bundles, ${limits.MAX_ASSET_CANDIDATES} discovered assets per phase, and ${limits.MAX_INLINE_SCRIPTS} inline scripts.`,
        'Third-party CDN assets, authenticated routes, dynamically evaluated or heavily obfuscated code, and unknown credential formats cannot be guaranteed to be discovered.',
        'Finding no potential secrets does not mean the website is 100% secure; discovering a public API endpoint URL does not automatically mean the API is vulnerable.',
        'TesterScan never executes target JavaScript, submits forms, fuzzes endpoints, or makes verification requests with detected keys.'
      ]
    }
  };
}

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

/** Runs the passive frontend JS & secret scan for verified active Pro or Max users. */
export async function handleSecretScan(request, env, corsHeaders) {
  const parsed = await parseBoundedJson(request, 4_096, 'Scan request is too large.');
  if (!parsed.ok) {
    return jsonResponse({ success: false, error: parsed.error }, parsed.status, corsHeaders);
  }
  const body = parsed.body || {};

  const access = await verifyPaidAccess(request, env, {
    orderId: body.orderId,
    orderToken: body.orderToken,
    requiredPlan: 'pro'
  });
  if (!access.allowed) {
    return jsonResponse({
      success: false,
      upgradeRequired: true,
      requiredPlan: 'pro',
      currentPlan: access.plan || 'free',
      error: 'An active TesterScan Pro or Max plan is required to run the passive frontend JavaScript scan. Upgrade your plan to unlock.'
    }, 403, corsHeaders);
  }

  if (hasRateLimitStore(env)) {
    const clientIp = request.headers.get('cf-connecting-ip') || 'unknown-ip';
    const allowed = await checkRateLimit(env, `secret-scan-limit:${clientIp}`, 5, 900);
    if (allowed === false) {
      return jsonResponse({
        success: false,
        error: 'Frontend scan limit reached. Please wait 15 minutes before trying again.'
      }, 429, corsHeaders);
    }
  }

  try {
    const secretScan = await executeSecretScan({
      url: body.url,
      authorized: body.authorized
    });
    return jsonResponse({ success: true, secretScan }, 200, corsHeaders);
  } catch (error) {
    const message = error instanceof Error ? error.message : 'The frontend scan could not be completed.';
    const status = /Confirm that|Enter a valid|Only HTTP|cannot include|standard HTTP|public domain/i.test(message) ? 400 : 422;
    return jsonResponse({ success: false, error: message }, status, corsHeaders);
  }
}
