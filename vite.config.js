import { prepareImages } from './prepare-images.js';
import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';

function createMemoryKv() {
  const store = new Map();
  return {
    async get(key) {
      const entry = store.get(key);
      if (!entry) return null;
      if (entry.expiresAt && Date.now() > entry.expiresAt) {
        store.delete(key);
        return null;
      }
      return entry.value;
    },
    async put(key, value, options = {}) {
      const ttlSeconds = Number(options?.expirationTtl) || 0;
      store.set(key, {
        value: String(value),
        expiresAt: ttlSeconds > 0 ? Date.now() + ttlSeconds * 1000 : 0
      });
    },
    async delete(key) {
      store.delete(key);
    }
  };
}

function createMemoryDoNamespace(getDoClass) {
  const instances = new Map();
  return {
    idFromName(name) {
      return String(name);
    },
    get(id) {
      const key = String(id);
      if (!instances.has(key)) {
        const storageMap = new Map();
        const state = {
          storage: {
            async get(k) {
              return storageMap.has(k) ? structuredClone(storageMap.get(k)) : undefined;
            },
            async put(k, v) {
              storageMap.set(k, structuredClone(v));
            },
            async delete(k) {
              return storageMap.delete(k);
            }
          }
        };
        const DoClass = getDoClass();
        instances.set(key, new DoClass(state, {}));
      }
      const instance = instances.get(key);
      return {
        fetch(url, init) {
          return instance.fetch(new Request(url, init));
        }
      };
    }
  };
}

function readLocalWorkerVars() {
  const varsPath = fileURLToPath(new URL('./backend/.dev.vars', import.meta.url));
  const vars = {};
  try {
    const raw = fs.readFileSync(varsPath, 'utf8');
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;
      const eqIndex = trimmed.indexOf('=');
      if (eqIndex <= 0) continue;
      const key = trimmed.slice(0, eqIndex).trim();
      let value = trimmed.slice(eqIndex + 1).trim();
      if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
        value = value.slice(1, -1);
      }
      vars[key] = value;
    }
  } catch {
    // Optional local .dev.vars file.
  }
  return vars;
}

function createLocalD1() {
  let dbPromise = null;
  async function getSqlite() {
    if (!dbPromise) {
      dbPromise = (async () => {
        const { DatabaseSync } = await import('node:sqlite');
        const sqlite = new DatabaseSync(':memory:');
        const migrationsDir = fileURLToPath(new URL('./backend/migrations', import.meta.url));
        const files = fs.readdirSync(migrationsDir).filter((name) => name.endsWith('.sql')).sort();
        for (const file of files) {
          sqlite.exec(fs.readFileSync(`${migrationsDir}/${file}`, 'utf8'));
        }
        return sqlite;
      })().catch(() => null);
    }
    return dbPromise;
  }

  function makeStatement(sql, boundArgs = []) {
    return {
      bind(...args) {
        return makeStatement(sql, args);
      },
      async first() {
        const sqlite = await getSqlite();
        if (!sqlite) return null;
        const row = sqlite.prepare(sql).get(...boundArgs);
        return row === undefined ? null : { ...row };
      },
      async all() {
        const sqlite = await getSqlite();
        if (!sqlite) return { results: [], success: false };
        const results = sqlite.prepare(sql).all(...boundArgs).map((row) => ({ ...row }));
        return { results, success: true };
      },
      async run() {
        const sqlite = await getSqlite();
        if (!sqlite) return { success: false, meta: { changes: 0, last_row_id: 0 } };
        const info = sqlite.prepare(sql).run(...boundArgs);
        return {
          success: true,
          meta: {
            changes: Number(info.changes || 0),
            last_row_id: Number(info.lastInsertRowid || 0)
          }
        };
      }
    };
  }

  return {
    prepare(sql) {
      return makeStatement(sql);
    },
    async batch(statements) {
      const results = [];
      for (const stmt of statements) results.push(await stmt.run());
      return results;
    }
  };
}

function localAssessmentApi() {
  const kv = createMemoryKv();
  const localDb = createLocalD1();
  let doClassRef = null;
  const contactDo = createMemoryDoNamespace(() => doClassRef);
  const workerEntry = fileURLToPath(new URL('./backend/src/index.js', import.meta.url));

  return {
    name: 'testerscan-local-assessment-api',
    configureServer(server) {
      server.middlewares.use(async (req, res, next) => {
        if (!req.url || !req.url.startsWith('/api/')) return next();

        try {
          const chunks = [];
          for await (const chunk of req) {
            chunks.push(typeof chunk === 'string' ? Buffer.from(chunk) : chunk);
          }
          const bodyBuffer = Buffer.concat(chunks);
          const protocol = req.socket?.encrypted ? 'https' : 'http';
          const host = req.headers.host || 'localhost:3000';
          const headers = new Headers();

          for (const [key, value] of Object.entries(req.headers)) {
            const lower = key.toLowerCase();
            if (key.startsWith(':') || lower === 'host' || lower === 'connection' || lower === 'content-length') continue;
            if (Array.isArray(value)) {
              for (const item of value) headers.append(key, item);
            } else if (typeof value === 'string') {
              headers.set(key, value);
            }
          }
          if (!headers.has('cf-connecting-ip')) {
            headers.set('cf-connecting-ip', req.socket?.remoteAddress || '127.0.0.1');
          }

          const method = req.method || 'GET';
          const hasBody = method !== 'GET' && method !== 'HEAD' && bodyBuffer.length > 0;
          const requestOrigin = headers.get('origin') || `${protocol}://${host}`;
          const devVars = readLocalWorkerVars();
          const workerMod = await server.ssrLoadModule(workerEntry);
          const worker = workerMod.default;
          doClassRef = workerMod.ContactOtpDurableObject;
          const webRequest = new Request(`${protocol}://${host}${req.url}`, {
            method,
            headers,
            body: hasBody ? bodyBuffer : undefined
          });

          const webResponse = await worker.fetch(
            webRequest,
            { TURNSTILE_SECRET_KEY: '1x0000000000000000000000000000000AA', ...devVars, CHRISTMAS_OFFER: 'enabled', ALLOWED_ORIGIN: requestOrigin, DB: localDb, SCAN_LIMITS: kv, CONTACT_OTP_DO: contactDo },
            {}
          );

          res.statusCode = webResponse.status;
          webResponse.headers.forEach((value, key) => {
            res.setHeader(key, value);
          });
          res.end(Buffer.from(await webResponse.arrayBuffer()));
        } catch (error) {
          res.statusCode = 500;
          res.setHeader('Content-Type', 'application/json');
          res.end(JSON.stringify({
            success: false,
            error: error instanceof Error ? error.message : 'Local assessment middleware failed.'
          }));
        }
      });
    }
  };
}

// Serve the standalone pages at the same URLs used by the footer on static hosting.
function localLegalPages() {
  return {
    name: 'testerscan-local-legal-pages',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((req, _res, next) => {
        if (req.method === 'GET' || req.method === 'HEAD') {
          req.url = req.url?.replace(/^\/(terms|privacy)\/?(?=\?|$)/, '/$1/index.html');
        }
        next();
      });
    }
  };
}

// A second, static script-src in HTML would reject Cloudflare's per-response
// nonce. Keep the meta fallback unless the live header covers the entire policy.
async function hasEdgeCsp() {
  if (process.env.TESTERSCAN_PAGES_BUILD !== 'true') return false;
  const headers = fs.readFileSync(new URL('./public/_headers', import.meta.url), 'utf8');
  const expected = headers.match(/^\s*Content-Security-Policy:\s*(.+)$/mi)?.[1]?.trim();
  if (!expected) return false;
  try {
    const results = await Promise.all(['/', '/plans/'].map(async path => {
      const response = await fetch('https://testerscan.me' + path, {
        method: 'HEAD', redirect: 'error', signal: AbortSignal.timeout(8000)
      });
      const policy = response.headers.get('content-security-policy') || '';
      const nonce = policy.match(/script-src 'self' 'nonce-([A-Za-z0-9+/_-]{22,}={0,2})' /)?.[1];
      if (!response.ok || !nonce || policy.replace(` 'nonce-${nonce}'`, '') !== expected) return null;
      return nonce;
    }));
    return results.every(Boolean) && results[0] !== results[1];
  } catch {
    return false;
  }
}

function productionCspPlugin() {
  const csp = [
    "default-src 'self'",
    "script-src 'self' https://accounts.google.com/gsi/client https://static.cloudflareinsights.com https://challenges.cloudflare.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://accounts.google.com/gsi/style",
    "frame-src https://accounts.google.com/gsi/ https://challenges.cloudflare.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob: https://*.googleusercontent.com https://*.tiktokcdn.com https://*.tiktokcdn-us.com",
    "connect-src 'self' https: https://accounts.google.com/gsi/",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'self'",
    'upgrade-insecure-requests'
  ].join('; ');

  return {
    name: 'testerscan-production-csp',
    apply: 'build',
    async transformIndexHtml(html) {
      if (await hasEdgeCsp()) return html;
      return html.replace(
        '<meta charset="UTF-8" />',
        `<meta charset="UTF-8" />\n    <meta http-equiv="Content-Security-Policy" content="${csp}" />`
      );
    },
    closeBundle() {
      const cnameSrc = fileURLToPath(new URL('./CNAME', import.meta.url));
      const cnameDest = fileURLToPath(new URL('./dist/CNAME', import.meta.url));
      try {
        if (fs.existsSync(cnameSrc)) {
          fs.copyFileSync(cnameSrc, cnameDest);
        }
      } catch {
        // Skip if CNAME is absent.
      }

      // Emit crawlable HTTP 200 entry HTML pages for every public SEO route on GitHub Pages.
      const distIndexPath = fileURLToPath(new URL('./dist/index.html', import.meta.url));
      if (!fs.existsSync(distIndexPath)) return;
      const baseHtml = fs.readFileSync(distIndexPath, 'utf8');
      const seoRoutes = [
        {
          dir: 'about',
          url: 'https://testerscan.me/about/',
          title: 'About TesterScan — Read-Only Website Security Assessment',
          description: 'Learn what TesterScan (testerscan.me) checks, how passive HTTPS, security header, and DNS assessments work, and about its official owner, Earlnis Willan A. Pajo (Earlnis Pajo).',
          fallback: '<main><h1>About TesterScan (testerscan.me)</h1><p>TesterScan is a read-only public website security configuration assessment platform owned by Earlnis Willan A. Pajo (Earlnis Pajo), Owner of TesterScan.me. Official owner portfolio: <a href="https://earlnis.dev/">https://earlnis.dev/</a>.</p><p><a href="/owner/">Official Owner Page</a> · <a href="/portfolio/">Portfolio</a> · <a href="/contact/">Contact</a></p></main>'
        },
        {
          dir: 'owner',
          url: 'https://testerscan.me/owner/',
          title: 'Earlnis Willan A. Pajo (Earlnis Pajo) — Official Owner of TesterScan.me',
          description: 'Official ownership record for TesterScan.me. Earlnis Willan A. Pajo, professionally known as Earlnis Pajo, is the Owner of TesterScan.me. Official portfolio: https://earlnis.dev/.',
          fallback: '<main><h1>Earlnis Willan A. Pajo — Owner of TesterScan.me</h1><p>Owner: Earlnis Willan A. Pajo. Professional Name: Earlnis Pajo. Official Role: OWNER OF TESTERSCAN.ME. Official Website: <a href="https://testerscan.me/">https://testerscan.me/</a>. Official Personal Portfolio: <a href="https://earlnis.dev/">https://earlnis.dev/</a>.</p><p>Who owns TesterScan.me? TesterScan.me is officially owned by Earlnis Willan A. Pajo (Earlnis Pajo).</p></main>'
        },
        {
          dir: 'portfolio',
          url: 'https://testerscan.me/portfolio/',
          title: 'Earlnis Pajo Portfolio — Official Owner of TesterScan.me',
          description: 'Official link to the personal portfolio of Earlnis Willan A. Pajo (Earlnis Pajo), Owner of TesterScan.me, hosted at https://earlnis.dev/.',
          fallback: '<main><h1>Earlnis Pajo — Official Portfolio</h1><p>The official personal portfolio of Earlnis Willan A. Pajo (Earlnis Pajo), Owner of TesterScan.me, is hosted at <a href="https://earlnis.dev/">https://earlnis.dev/</a>.</p></main>'
        },
        {
          dir: 'contact',
          url: 'https://testerscan.me/contact/',
          title: 'Contact TesterScan — Official Inquiries & Support',
          description: 'Contact TesterScan (testerscan.me), owned by Earlnis Willan A. Pajo (Earlnis Pajo), through our free verified email inquiry form.',
          fallback: '<main><h1>Contact TesterScan</h1><p>Send a verified inquiry to TesterScan (testerscan.me), owned by Earlnis Willan A. Pajo (Earlnis Pajo). Official owner portfolio: <a href="https://earlnis.dev/">https://earlnis.dev/</a>.</p></main>'
        }
      ];

      for (const route of seoRoutes) {
        const routeHtml = baseHtml
          .replace(/<title>[^<]*<\/title>/, `<title>${route.title}</title>`)
          .replace(/<meta name="description" content="[^"]*"\s*\/>/, `<meta name="description" content="${route.description}" />`)
          .replace(/<meta property="og:title" content="[^"]*"\s*\/>/, `<meta property="og:title" content="${route.title}" />`)
          .replace(/<meta property="og:description" content="[^"]*"\s*\/>/, `<meta property="og:description" content="${route.description}" />`)
          .replace(/<meta property="og:url" content="[^"]*"\s*\/>/, `<meta property="og:url" content="${route.url}" />`)
          .replace(/<meta name="twitter:title" content="[^"]*"\s*\/>/, `<meta name="twitter:title" content="${route.title}" />`)
          .replace(/<meta name="twitter:description" content="[^"]*"\s*\/>/, `<meta name="twitter:description" content="${route.description}" />`)
          .replace(/<link rel="canonical" href="[^"]*"\s*\/>/, `<link rel="canonical" href="${route.url}" />`)
          .replace('<div id="root"></div>', `<div id="root">${route.fallback}</div>`);
        const dirPath = fileURLToPath(new URL(`./dist/${route.dir}`, import.meta.url));
        fs.mkdirSync(dirPath, { recursive: true });
        fs.writeFileSync(`${dirPath}/index.html`, routeHtml, 'utf8');
      }

      // Emit HTTP 200 SPA entry pages for app/auth routes (noindex) to prevent 404 console errors on direct navigation.
      const appRoutes = [
        { dir: 'login', title: 'Sign in — TesterScan' },
        { dir: 'dashboard', title: 'Security Overview — TesterScan' },
        { dir: 'history', title: 'Assessment History — TesterScan' },
        { dir: 'reports', title: 'Security Reports — TesterScan' },
        { dir: 'insights', title: 'Security Insights — TesterScan' },
        { dir: 'plans', title: 'Plans & Billing — TesterScan' },
        { dir: 'settings', title: 'Workspace Settings — TesterScan' }
      ];
      for (const appRoute of appRoutes) {
        const appHtml = baseHtml
          .replace(/<title>[^<]*<\/title>/, `<title>${appRoute.title}</title>`)
          .replace(/<meta name="robots" content="[^"]*"\s*\/>/, '<meta name="robots" content="noindex, nofollow" />');
        const dirPath = fileURLToPath(new URL(`./dist/${appRoute.dir}`, import.meta.url));
        fs.mkdirSync(dirPath, { recursive: true });
        fs.writeFileSync(`${dirPath}/index.html`, appHtml, 'utf8');
      }
    }
  };
}

export default defineConfig(async ({ command, mode }) => {
  await prepareImages();
  const loaded = loadEnv(mode, process.cwd(), 'VITE_');
  const effectiveApiUrl = process.env.VITE_SECURITY_API_URL ?? loaded.VITE_SECURITY_API_URL ?? '';
  const isLocalApiInBuild = command === 'build' && /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(effectiveApiUrl.trim());

  return {
    plugins: [react(), localLegalPages(), localAssessmentApi(), productionCspPlugin()],
    base: '/',
    ...(isLocalApiInBuild ? {
      define: {
        'import.meta.env.VITE_SECURITY_API_URL': JSON.stringify('')
      }
    } : {}),
    server: {
      port: 3000,
      open: true,
      headers: {
        // Google Identity Services popup/FedCM mode requires popups allowed and no COEP isolation.
        'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
        'Cross-Origin-Embedder-Policy': 'unsafe-none'
      }
    },
    preview: {
      headers: {
        'Cross-Origin-Opener-Policy': 'same-origin-allow-popups',
        'Cross-Origin-Embedder-Policy': 'unsafe-none'
      }
    },
    build: {
      outDir: 'dist',
      assetsDir: 'assets',
      sourcemap: false
    }
  };
});
