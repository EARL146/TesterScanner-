# TesterScan deployment guide

TesterScan has two deployable pieces: a static React site and a dedicated Cloudflare Worker for live read-only assessments. The GitHub Pages workflow publishes the static site after a push to `main`; this guide does not trigger a deploy.

## 1. Build the frontend

```bash
npm ci
npm run build
```

The generated site is in `dist/`. The Vite base path and `CNAME` support the configured custom domain.

If the Worker is hosted separately from the site, set `VITE_SECURITY_API_URL` in the GitHub Actions environment before building. This value is public frontend configuration and must not contain a secret.

## 2. Deploy the Worker when ready

Deploy the dedicated `testerscan-assessment` Worker from the `backend` directory. Before deploying:

1. Confirm `ALLOWED_ORIGIN` in `backend/wrangler.toml` matches the site’s exact origin.
2. Configure the `SCAN_LIMITS` KV binding in `backend/wrangler.toml` for assessment rate limits.
3. Review the assessment route and its read-only target restrictions.
4. Run the Worker locally once, then deploy from the `backend` directory when you choose to publish it:

```bash
npm ci
npm run deploy
```

The frontend sends live assessments to `VITE_SECURITY_API_URL` or to `/api/assess` on the current site origin. Local Vite development defaults to `http://127.0.0.1:8787`.

## 3. Local verification

Run the frontend and Worker in separate terminals:

```bash
npm run dev
```

```bash
cd backend
npm ci
npm run dev
```

The Worker uses the configured Cloudflare KV binding for a five-assessment-per-15-minute IP limit and refuses assessments if KV is missing. Frontend report history stays in the user’s browser and is not uploaded.

## Assessment limitations

The Worker checks public DNS, makes read-only `HEAD` requests to the homepage, and uses a small ranged `GET` only if the origin rejects `HEAD`. It follows redirects only for the same hostname or its `www` variant and rejects private/reserved DNS answers and IP-literal targets. It does not crawl pages, probe ports, submit forms, or exploit vulnerabilities.

The snapshot reports only signals the HTTP and DNS responses expose. A successful HTTPS response confirms the runtime established a trusted connection at that time; the Worker does not report certificate expiry, supported cipher suites, or negotiated TLS versions. Findings are configuration observations, not confirmed vulnerabilities.
