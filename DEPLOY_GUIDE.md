# TesterScan setup and deployment guide

This project has a static React/Vite frontend and a Cloudflare Worker API. This guide documents manual setup only; no Worker or frontend deployment is triggered by this change.

## External accounts and values needed

- Cloudflare account access for the Worker, existing `SCAN_LIMITS` KV namespace, and the new `CONTACT_OTP_DO` Durable Object binding.
- The provisioned Cloudflare D1 database `testerscan-db`, bound as `DB` (database ID is recorded in `backend/wrangler.toml`).
- A Google Cloud project for workspace sign-in. Create a Web OAuth client in [Google Auth Platform](https://console.cloud.google.com/auth/clients); see Google's [official credential setup guide](https://developers.google.com/workspace/guides/create-credentials). The same client ID is now present in local frontend and Worker config; production still needs the same value in its build and Worker settings.
- A TikTok for Developers app with Login Kit enabled and the `user.info.basic` scope. The registered Web redirect URI must be the exact HTTPS callback documented below.
- Optional Upstash Redis database for atomic Worker rate-limit counters. The integration uses HTTPS REST; KV remains the fallback and stores other short-lived state. The free tier and limits can change; see [current Upstash Redis pricing](https://upstash.com/pricing/redis).
- Pro and Max checkout is paused. No payment provider credentials are needed until a new payment integration is implemented.
- Resend account, verified `testerscan.me` sending domain, and a Resend API key.
- DNS control for `testerscan.me`, to publish only the provider records generated for that Resend domain.
- GitHub Pages workflow access if/when publishing the static frontend.

## Environment and Cloudflare bindings

`backend/wrangler.toml` already declares:

- `ALLOWED_ORIGIN = "https://testerscan.me"` (the Worker also allows its `www` counterpart).
- Existing `SCAN_LIMITS` KV namespace IDs. Confirm these IDs still belong to this project before deploying; keep them if they are the live namespace.
- `CONTACT_OTP_DO`, backed by `ContactOtpDurableObject`, with the SQLite migration `v1`.
- `DB`, the Cloudflare D1 binding for `testerscan-db`, with SQL migrations in `backend/migrations/`.
- `nodejs_compat` and `global_fetch_strictly_public` compatibility flags for Worker runtime behavior.

Add these values as Cloudflare Worker secrets:

```powershell
Set-Location backend
npx wrangler secret put MAIL_API_KEY
npx wrangler secret put OTP_PEPPER
npx wrangler secret put TIKTOK_CLIENT_SECRET
```

Wrangler prompts for each value. `OTP_PEPPER` must be a randomly generated value of at least 32 characters. To generate one locally:

```powershell
node --input-type=commonjs -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

The Worker also reads `ADMIN_EMAIL` (fixed to `earlypajo@gmail.com`) and `MAIL_FROM` (currently `TesterScan <no-reply@testerscan.me>`). Keep the recipient server-side; no request field can change it. Pro and Max checkout remain paused.

| Name | Where it is set | Purpose |
| --- | --- | --- |
| `VITE_SECURITY_API_URL` | Frontend build environment | Public base URL for a separately hosted Worker; blank uses the current site origin. |
| `VITE_GOOGLE_CLIENT_ID` | Frontend `.env` / build environment | Public Google Web OAuth client ID used by the sign-in button. |
| `ALLOWED_ORIGIN` | Worker variable | Allowed site origin for browser API requests. |
| `ADMIN_EMAIL` | Worker variable | Fixed administrator recipient, `earlypajo@gmail.com`. |
| `MAIL_FROM` | Worker variable | Verified Resend sender, currently `TesterScan <no-reply@testerscan.me>`. |
| `MAIL_API_KEY` | Worker secret | Private Resend transactional email credential. |
| `OTP_PEPPER` | Worker secret | Random HMAC pepper, at least 32 characters. |
| `SCAN_LIMITS` | KV namespace binding | Existing assessment rate-limit storage. |
| `CONTACT_OTP_DO` | Durable Object binding | Transactional OTP, verification-token, cooldown, and contact-send state. |
| `DB` | D1 database binding | Account, hashed session, analytics, and historical billing records. |
| `GOOGLE_CLIENT_ID` | `backend/.dev.vars` locally; Worker variable when deployed | Same Google Web OAuth client ID, used by the Worker to validate sign-in audience; not a secret. |
| `TIKTOK_CLIENT_KEY` | `backend/.dev.vars` locally; Worker variable when deployed | TikTok Login Kit client key. |
| `TIKTOK_CLIENT_SECRET` | `backend/.dev.vars` locally; Worker secret when deployed | Private TikTok Login Kit credential. Never put it in frontend variables. |
| `TIKTOK_REDIRECT_URI` | `backend/.dev.vars` for local config; Worker variable when deployed | Exact registered HTTPS callback on the Worker host, ending in `/api/auth/tiktok/callback`. |
| `UPSTASH_REDIS_REST_URL` | `backend/.dev.vars` locally; Worker secret when deployed | Upstash Redis HTTPS endpoint used for atomic rate-limit counters. |
| `UPSTASH_REDIS_REST_TOKEN` | `backend/.dev.vars` locally; Worker secret when deployed | Private token for the Redis REST endpoint. Never add it to frontend variables. |
| `ALLOW_LOCAL_ORIGINS` | Optional local Worker variable only | Enables local browser origins during standalone Wrangler development; do not set in production. |

For local Vite development, copy `backend/.dev.vars.example` to `backend/.dev.vars` and fill in the values needed for the feature being reviewed. `.dev.vars` is ignored by Git. Redis settings are optional; when present, rate limits use Redis and fall back to `SCAN_LIMITS` KV during a Redis outage. Do not put private values in frontend variables or commit them.

## Redis rate-limit setup

The user selected Redis for rate limits alongside D1. The default integration uses Upstash Redis REST because Cloudflare Workers use HTTP fetch and cannot open Redis TCP connections. It executes rate-limit counter updates atomically with Redis `EVAL`. `SCAN_LIMITS` KV remains a fallback and continues to hold checkout idempotency and pending subscription bindings; D1 remains the source of durable user and payment records. Local Upstash EVAL passed an allow/block functional check on 2026-12-09. On 2026-12-10, both Redis secrets and the current Worker source were deployed to `testerscan-assessment`. A safe loopback assessment request returned HTTP 400 and an Upstash rate-limit counter increment was observed, confirming production Redis use without fetching a target site. Secret values are not stored in this guide.

1. Create a Redis database in [Upstash Console](https://console.upstash.com/).
2. Copy its REST URL and token into `backend/.dev.vars` as `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` for local Worker use.
3. Add both values as Cloudflare Worker secrets before deploying the Worker. Do not put either value in `VITE_` variables or the static frontend.
4. The current Upstash free tier lists 250 MB and 500,000 commands per month at $0; check the [live pricing page](https://upstash.com/pricing/redis) for current quotas. Upstash's [Cloudflare Workers guide](https://upstash.com/docs/redis/quickstarts/cloudflareworkers) documents its REST integration.

After creating the Redis database, the Worker secrets can be added from `backend`:

```powershell
npx wrangler secret put UPSTASH_REDIS_REST_URL
npx wrangler secret put UPSTASH_REDIS_REST_TOKEN
```

For production cookie sessions, give the Worker a same-site HTTPS hostname such as `api.testerscan.me` and set `VITE_SECURITY_API_URL` to it. A separate `workers.dev` host may be treated as a third-party cookie context by browsers. Keep `ALLOWED_ORIGIN` set to the frontend site and use the exact configured API hostname in the frontend build.

## Resend sending-domain setup

1. In Resend, add and verify `testerscan.me` (or a dedicated sending subdomain if you update `MAIL_FROM` to use it).
2. Copy the exact SPF/DKIM records Resend provides in its domain dashboard into DNS. Resend provides account/domain-specific DKIM values; do not invent them.
3. Create a Resend API key and store it as the Worker secret `MAIL_API_KEY`.
4. Keep `MAIL_FROM` on the verified sender domain and keep `ADMIN_EMAIL=earlypajo@gmail.com`.

The current DNS was checked against Cloudflare's `1.1.1.1` resolver on **2026-12-07**:

- MX: `eforward1.registrar-servers.com` through `eforward5.registrar-servers.com` (Namecheap email forwarding).
- Root SPF: `v=spf1 include:spf.efwd.registrar-servers.com ~all`.
- DMARC: `v=DMARC1; p=reject;`.

Preserve all five MX records and the existing DMARC `p=reject` policy. Do not publish a second root SPF record. If Resend requires an additional SPF mechanism at the root, merge the exact Resend mechanism into the existing single SPF record while retaining `include:spf.efwd.registrar-servers.com`; do not replace the Namecheap forwarding mechanism. If Resend offers SPF on a separate sending subdomain, follow its dashboard instructions for that hostname. Publish the exact DKIM records Resend supplies. Avoid changing unrelated DNS records.

The Worker uses Resend idempotency keys for OTP and administrator messages to protect retries from creating duplicate emails. Resend retains an idempotent request result for a limited period; see [Resend's idempotency-key documentation](https://resend.com/changelog/idempotency-keys). Domain records are generated by the account-specific [Resend domain workflow](https://resend.com/changelog/new-domains-workflow).

## Billing state

Pro and Max checkout are paused. `GET /api/billing/config` reports both plans as unavailable, the app has no active checkout or webhook routes, and `POST /api/secret-scan` returns HTTP 503 without fetching a target. No new payment can be initiated. The billing tables and existing records remain in D1 for historical recordkeeping; no billing migration or database deletion is part of this change. A new provider must be integrated and reviewed before checkout can be re-enabled.

Google, TikTok, and Gmail code sign-in remain separate from billing. Reports remain browser-local.
## D1 database foundation

The remote database `testerscan-db` contains account and historical billing tables. Existing billing data remains intact. Checkout is paused, and the Worker does not create new billing records.

Apply future migrations from `backend`:

```powershell
npx wrangler d1 migrations apply DB --local
```

The local migration is part of development verification. Apply it remotely only after the local suite passes and the user explicitly authorizes the remote database change; migration application does not deploy the Worker.

### Google sign-in client setup

1. In Google Cloud Console, select/create the project and create an OAuth client with application type **Web application**.
2. Add `http://localhost:3000` as an authorized JavaScript origin for local development. Add `https://testerscan.me` and, if the site will use it, `https://www.testerscan.me` for the production origin.
3. If the Google app is in Testing mode, add the accounts that need to sign in as test users.
4. Keep the OAuth client ID. Do not send or publish a client secret; the planned browser credential flow needs the client ID, and the Worker must verify the returned Google identity before creating a session.
5. The same client ID is configured locally in `.env` as `VITE_GOOGLE_CLIENT_ID` and in `backend/.dev.vars` as `GOOGLE_CLIENT_ID`. In production, set `VITE_GOOGLE_CLIENT_ID` in the frontend build environment and `GOOGLE_CLIENT_ID` as a Worker variable. Do not deploy until login and D1 session behavior has been reviewed.

The app uses Google's JavaScript credential flow and posts the signed ID token to `/api/auth/google`; the Worker verifies the signature, audience, issuer, and expiry before creating a session. If the user entered an email, the request includes `expectedEmail`, which the Worker compares with Google's verified email claim; otherwise it uses the verified claim. A separate `/api/auth/email/request-code` and `/api/auth/email/verify-code` flow sends a single-use code to Gmail and creates a session only after the correct code is entered. Neither flow offers an unauthenticated account-existence lookup. The Google flow does not use a client secret or OAuth redirect URI.

### TikTok Login Kit setup

1. In TikTok for Developers, create or open the app, add **Login Kit**, and enable the `user.info.basic` scope.
2. Register the exact HTTPS callback on the Worker host in the Login Kit settings. Use `https://testerscan.me/api/auth/tiktok/callback` if the Worker runs on `testerscan.me`, or `https://api.testerscan.me/api/auth/tiktok/callback` if it runs on `api.testerscan.me`. The callback must be static, must match the Worker origin exactly, and must be same-site with the frontend. Direct `localhost` callbacks are not supported.
3. Set `TIKTOK_CLIENT_KEY` and `TIKTOK_REDIRECT_URI` as Worker variables, and set `TIKTOK_CLIENT_SECRET` as a Worker secret. The ignored `backend/.dev.vars` file can hold local copies, but direct localhost sign-in cannot complete this HTTPS callback flow; use a staging Worker with a registered HTTPS hostname to try the full flow. Do not put the secret in a `VITE_` variable or commit it.
4. Apply `backend/migrations/0004_tiktok_login.sql` to the local D1 database before testing. The migration expands the identity-provider constraint and adds short-lived TikTok account-link challenges. Do not apply it remotely as part of local development.
5. A new TikTok identity must verify a Gmail address once because TikTok's basic profile returns an open ID, display name, and avatar, but no email. The Worker links that verified email to the TikTok identity; later TikTok sign-ins go straight to the dashboard. The app exchanges the authorization code server-side and does not keep TikTok access tokens after reading the basic profile.

TikTok's Web flow sends the user through its authorization page, returns an authorization code and state, and requires the server to validate state and exchange the code using the client secret. See TikTok's [Web Login Kit guide](https://developers.tiktok.com/docs/en/login-kit-web), [OAuth token guide](https://developers.tiktok.com/docs/en/oauth-get-a-user-access-token), and [Get User Info API](https://developers.tiktok.com/docs/en/tiktok-api-v2-get-user-info/).

## Local setup and checks

From the repository root in PowerShell:

```powershell
npm ci
Copy-Item backend/.dev.vars.example backend/.dev.vars
# Edit backend/.dev.vars with test credentials and a random OTP_PEPPER.
npm run dev
```

The Vite development adapter handles `/api/*` and uses in-memory KV/DO adapters. To run Wrangler directly in another terminal:

```powershell
Set-Location backend
npm ci
npm run dev
```

From the repository root, run `npm run check` to run the backend automated suite and frontend production build. GitHub Actions runs the same check on pull requests to `main` and by manual dispatch; the workflow does not deploy.

```powershell
npm run check
```

If the Worker is on a separate origin, set the public Vite build variable `VITE_SECURITY_API_URL` to its base URL and make sure `ALLOWED_ORIGIN` matches `https://testerscan.me`. GitHub Pages must build with that variable available in the workflow environment. Do not put Worker secrets, Resend keys, or the OTP pepper in GitHub frontend build variables.

## Manual release steps

### Cloudflare Worker

Review the KV IDs and `ALLOWED_ORIGIN`, confirm the required Worker secrets, then deploy manually from `backend`. No payment secrets are required while checkout is paused. Add optional Upstash secrets only after creating a Redis database:

```powershell
Set-Location backend
npm ci
npm run deploy
```

This applies the Durable Object SQLite migration declared in `backend/wrangler.toml`. Cloudflare's [Wrangler configuration guide](https://developers.cloudflare.com/workers/wrangler/configuration/) documents the migration configuration. Confirm the Worker deployment and API origin before building the public frontend.

### Frontend

The existing `.github/workflows/deploy.yml` publishes the static site through GitHub Pages when its configured workflow runs. Set `VITE_SECURITY_API_URL` in the workflow environment if needed, review the generated `dist/` output, then publish through the repository's normal release process. Do not put private Worker secrets in the static site.

## Implemented API routes

| Method | Route | Access |
| --- | --- | --- |
| `POST` | `/api/assess` | Free, authorization confirmation and IP rate limit |
| `POST` | `/api/auth/google` | Verify Google ID token and create a D1 user/session |
| `GET` | `/api/auth/tiktok/start` | Start TikTok Login Kit OAuth and issue anti-forgery state cookie |
| `GET` | `/api/auth/tiktok/callback` | Exchange TikTok authorization code, fetch basic profile, then sign in or finish Gmail linking |
| `POST` | `/api/auth/email/request-code` | Send a rate-limited, single-use sign-in code to Gmail |
| `POST` | `/api/auth/email/verify-code` | Verify the Gmail code and create a D1 user/session |
| `GET` | `/api/auth/session` | Read the current session profile |
| `POST` | `/api/auth/logout` | Revoke the D1 session and expire the cookie |
| `POST` | `/api/secret-scan` | Returns HTTP 503 while paid plans are paused; does not fetch a target |
| `GET` | `/api/billing/config` | Public Pro/Max availability, currently paused |
| `POST` | `/api/contact/request-otp` | Free Gmail OTP request, bounded and rate limited |
| `POST` | `/api/contact/verify-otp` | Atomic OTP validation and verification token issue |
| `POST` | `/api/contact/send` | Single-use verified contact message delivery to the configured admin |

## Scanner and delivery boundaries

The Pro scanner uses the existing public-target validation, rejects private/reserved addresses and unsupported ports, rechecks redirect destinations, restricts JavaScript downloads to the target origin, and applies byte, time, concurrency, and asset limits. Cloudflare's [`global_fetch_strictly_public` compatibility flag](https://developers.cloudflare.com/workers/configuration/compatibility-flags/) adds runtime enforcement that Worker `fetch` targets public addresses. The Worker validates DNS before each fetch and redirect, but does not pin the outgoing connection to the exact DNS answer it checked; this runtime flag is the additional barrier against a changed DNS answer resolving to a private destination. The scanner does not execute JavaScript or actively test discovered APIs. Reports mask credential evidence and list scan limitations.

The Contact Us flow accepts `@gmail.com` addresses only. OTPs expire after five minutes, allow at most five attempts, have a 60-second resend cooldown, and are stored with the message binding in a Durable Object rather than KV. The OTP is emailed only to the submitted user address. The administrator email is delivered only after verification and only reported as successful when Resend accepts the message.

Email delivery cannot be confirmed until the sender domain is verified and real Worker secrets are configured. The Worker cannot safely generate the exact DKIM values until Resend provides them in the account dashboard.

> **Billing readiness:** Pro and Max checkout are paused. See [PRODUCTION_PAYMENT_READINESS.md](PRODUCTION_PAYMENT_READINESS.md) for the current payment status and release boundary.

