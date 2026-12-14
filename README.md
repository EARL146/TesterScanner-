# This project is open-source and free to use under the MIT License.

# TesterScan

TesterScan is a read-only website security assessment app built with React, Vite, and a Cloudflare Worker. The free assessment reports public HTTPS behavior, security headers, and DNS records. Pro and Max plan information remains visible, but paid checkout is paused and no new payments can be started. Historical billing records remain in D1.

Contact Us is free for everyone. It verifies an `@gmail.com` address with a one-time code before sending the exact verified message to the TesterScan administrator.

## Account database status

Cloudflare D1 is provisioned as `testerscan-db` and bound to the Worker as `DB`. It stores accounts, sessions, analytics, and historical billing rows. Billing tables are retained for recordkeeping, but no payment provider or checkout endpoint is active. Workspace sign-in supports Google, TikTok, or a one-time code sent to Gmail. Google ID tokens are verified by the Worker. TikTok uses server-side OAuth and verifies its state cookie; first-time TikTok sign-in asks the user to verify a Gmail address because TikTok's basic profile does not provide an email. Contact Us OTP is a separate feature. Reports themselves remain browser-local.

## Redis rate limits

The Worker can use optional Upstash Redis REST for atomic rate-limit counters. Cloudflare KV remains the fallback for those counters and other short-lived state; D1 remains the durable account and historical billing database. The Worker uses HTTPS REST because Cloudflare Workers do not support Redis TCP connections. No Upstash database or credentials have been provisioned yet.

Create a Redis database in [Upstash](https://console.upstash.com/) and add `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` to `backend/.dev.vars`. For Cloudflare, store them as Worker secrets. The [current Upstash free plan](https://upstash.com/pricing/redis) lists 250 MB and 500,000 commands per month at $0; review the provider's live limits before relying on it. See the [Cloudflare Workers connection guide](https://upstash.com/docs/redis/quickstarts/cloudflareworkers).

## Features

- **Free assessment:** HTTPS redirect behavior, six response headers, public A/AAAA/NS/MX/CAA records, local-browser history, and JSON export.
- **Pro and Max:** plan descriptions remain available, but checkout is paused. The Pro/Max frontend scan endpoint returns HTTP 503 until a payment integration is implemented.
- **Contact Us:** sends a six-digit, five-minute Gmail OTP; verification is bound to the original name, email, subject, and message and stored transactionally in a Cloudflare Durable Object.
- **Intro:** the intro screen no longer offers a Skip button.

Pro scans are passive. They do not execute target JavaScript, load third-party CDN bundles, log into sites, submit forms, probe APIs, or test detected credentials. Public endpoint discovery alone does not mean an endpoint is vulnerable. Coverage is bounded and cannot guarantee finding every hidden, dynamic, encoded, or unknown credential.

Only assess sites you own or have permission to assess. TesterScan does not perform a penetration test or guarantee that a site is secure.

## Local development

Use PowerShell from the repository root:

```powershell
npm ci
Copy-Item backend/.dev.vars.example backend/.dev.vars
```

Edit `backend/.dev.vars` with a Resend API key for a verified sending domain and a random `OTP_PEPPER` of at least 32 characters. No payment credentials are currently needed. Generate a pepper with:

```powershell
node --input-type=commonjs -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Then start the frontend and its local API adapter:

```powershell
npm run dev
```

Vite serves the app on port 3000 and handles `/api/*` locally with in-memory rate-limit and Durable Object adapters. To run the Worker through Wrangler separately, use another terminal:

```powershell
Set-Location backend
npm ci
npm run dev
```

Set `VITE_SECURITY_API_URL` to the Worker origin when the frontend and Worker are hosted separately. This is public build-time configuration; never put private keys in a `VITE_` variable.

The same Google Web client ID is configured locally in `.env` as `VITE_GOOGLE_CLIENT_ID` and `backend/.dev.vars` as `GOOGLE_CLIENT_ID`. TikTok Login Kit uses `TIKTOK_CLIENT_KEY`, `TIKTOK_CLIENT_SECRET`, and `TIKTOK_REDIRECT_URI` in the Worker; only the secret belongs in a Worker secret. For setup instructions and the exact callback URL, see [DEPLOY_GUIDE.md](./DEPLOY_GUIDE.md#tiktok-login-kit-setup).

To use the local D1 database while developing, set `VITE_SECURITY_API_URL=http://localhost:8787` in `.env`, then run `npm run dev` from the repository root and `npm run dev` from `backend` in separate terminals. The Vite in-memory adapter does not include D1.

For production sign-in cookies, the Worker should use a same-site HTTPS hostname such as `api.testerscan.me`; browsers may block cookies from a separate `workers.dev` site.

### Cloudflare D1 schema

The D1 binding and migrations live in `backend/wrangler.toml` and `backend/migrations/`. To apply pending schema changes locally:

```powershell
Set-Location backend
npx wrangler d1 migrations apply DB --local
```

Do not apply migrations to the remote D1 database as part of local development. The remote schema remains at its last reviewed version until the user explicitly chooses to update it.

To view subscriptions, payer addresses, and per-month payment records in **Cloudflare Dashboard → Workers & Pages → D1 → `testerscan-db` → Console**, run:

```powershell
npx wrangler d1 migrations apply DB --remote
```

Do not add credentials or raw payment secrets to D1. Account sessions are created only after Google token verification, TikTok OAuth plus state validation, or Gmail OTP verification. Existing billing records are kept for historical reference; checkout is paused and no new payment rows are being written.

To view customer and payer records, open **Cloudflare Dashboard → Workers & Pages → D1 → `testerscan-db` → Console** and run:

```sql
SELECT u.email AS account_email, s.payer_email, s.domain, s.plan, s.status,
       s.amount_cents, s.currency, s.started_at, s.current_period_ends_at
FROM domain_subscriptions s
LEFT JOIN users u ON u.id = s.user_id
ORDER BY s.created_at DESC;

SELECT u.email AS account_email, p.payer_email, p.domain, p.status,
       p.amount_cents, p.currency, p.paid_at
FROM one_time_payments p
LEFT JOIN users u ON u.id = p.user_id
ORDER BY p.created_at DESC;

SELECT u.email AS account_email, s.payer_email, s.domain, s.plan,
       p.provider_transaction_id, p.status, p.amount_cents, p.currency, p.paid_at
FROM subscription_payments p
JOIN domain_subscriptions s ON s.id = p.subscription_id
LEFT JOIN users u ON u.id = s.user_id
ORDER BY p.paid_at DESC;
```

These tables remain empty until a user signs in and a payment completes.

### Automated checks

Install root and backend dependencies, then run `npm run check` from the repository root. It runs the backend automated suite and builds the frontend. A GitHub Actions check runs on pull requests to `main` and by manual dispatch; it does not deploy the site.

## Verification and build

Run the backend suite and frontend production build:

```powershell
Set-Location backend
npm test
Set-Location ..
npm run build
```

The frontend build is written to `dist/`. The Worker tests use fake credentials and mocked provider/network calls.

## API routes

| Method | Route | Purpose |
| --- | --- | --- |
| `POST` | `/api/assess` | Free read-only HTTPS, headers, and DNS assessment |
| `POST` | `/api/auth/google` | Verify Google ID token, optionally match the entered email, create/load account, and issue an HttpOnly session cookie |
| `GET` | `/api/auth/tiktok/start` | Start TikTok Login Kit OAuth with a one-time state cookie |
| `GET` | `/api/auth/tiktok/callback` | Verify TikTok OAuth, load basic profile data, and sign in or request Gmail verification to link the account |
| `GET` | `/api/auth/session` | Return the signed-in account profile for the current session |
| `POST` | `/api/auth/logout` | Revoke the current D1 session and clear its cookie |
| `GET` | `/api/billing/config` | Report that Pro and Max checkout are paused |
| `POST` | `/api/secret-scan` | Returns HTTP 503 while paid plan checkout is paused |
| `POST` | `/api/contact/request-otp` | Validate the contact form and email an OTP to the submitted Gmail address |
| `POST` | `/api/contact/verify-otp` | Verify the OTP and issue a short-lived, single-use token |
| `POST` | `/api/contact/send` | Send the exact verified message to the configured administrator |

All sensitive JSON responses use `Cache-Control: no-store`. The backend never returns raw detected credentials or OTPs.

Workspace login supports Google, TikTok, and Gmail one-time-code sign-in. TikTok's basic profile API does not return an email, so a new TikTok identity is linked to a verified Gmail account once; subsequent TikTok sign-ins use that link. Google ID tokens and TikTok OAuth state are verified server-side. Email sign-in requires a code delivered to the Gmail inbox. An address alone is never used to query account existence. Contact Us OTP remains separate.

## Deployment

No deployment is performed by local builds or tests. Read [DEPLOY_GUIDE.md](./DEPLOY_GUIDE.md) for Cloudflare bindings, Resend, DNS preservation, and manual release steps.
