# This project is open-source and free to use under the <h1>MIT License</h1>.

# TesterScan

TesterScan is a read-only website security assessment experience built with React and Vite. It gives website owners a concise snapshot of public HTTPS behavior, common response headers, and DNS records.

## What it checks

- A trusted HTTPS connection and the HTTP-to-HTTPS redirect path.
- Six common HTTP security headers on the homepage response.
- Public A, AAAA, NS, MX, and CAA DNS records.
- Evidence-based findings with practical next steps.
- Assessment history saved locally in the current browser and JSON report export.

Assessments are intentionally limited. They do not crawl a site, scan ports, submit forms, or exploit vulnerabilities. A successful snapshot is not a penetration test or a guarantee that a website is secure. HTTPS certificate expiry, cipher suites, and negotiated TLS details are not available through the safe HTTP probe.

Only assess a website you own or have explicit permission to test. The user confirms this before each assessment. The Worker accepts public domain names only, checks DNS for non-public addresses, limits redirects to the same host or its `www` variant, and requires the KV binding for a five-assessment-per-15-minute IP limit.

## Run locally

Install the frontend dependencies and start Vite:

```bash
npm ci
npm run dev
```

In a second terminal, start the existing Cloudflare Worker locally:

```bash
cd backend
npm ci
npm run dev
```

The Vite development build sends assessment requests to `http://127.0.0.1:8787` by default. Set `VITE_SECURITY_API_URL` to use a different Worker URL. The Worker allows its configured site origin and local Vite origins.

Create a production frontend build with:

```bash
npm run build
```

## Deployment notes

The static site can be hosted by the GitHub Pages workflow. Live assessments require deploying the `testerscan-assessment` Cloudflare Worker and configuring its `SCAN_LIMITS` KV binding. Set `VITE_SECURITY_API_URL` when the Worker is hosted at a separate origin.

The worker uses Cloudflare DNS over HTTPS for public DNS lookups. Scan results are returned to the browser and saved to local storage; there is no account database or remote scan-history store. Do not commit secrets or API credentials to the frontend.

Deployment remains a manual step. Review [DEPLOY_GUIDE.md](./DEPLOY_GUIDE.md) before publishing the frontend or Worker.
