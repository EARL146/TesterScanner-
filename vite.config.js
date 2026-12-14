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
            { ...devVars, ALLOWED_ORIGIN: requestOrigin, DB: localDb, SCAN_LIMITS: kv, CONTACT_OTP_DO: contactDo },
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

function productionCspPlugin() {
  const csp = [
    "default-src 'self'",
    "script-src 'self' https://accounts.google.com/gsi/client https://static.cloudflareinsights.com",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com https://accounts.google.com/gsi/style",
    "frame-src https://accounts.google.com/gsi/",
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
    transformIndexHtml(html) {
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
    }
  };
}

export default defineConfig(({ command, mode }) => {
  const loaded = loadEnv(mode, process.cwd(), 'VITE_');
  const effectiveApiUrl = process.env.VITE_SECURITY_API_URL ?? loaded.VITE_SECURITY_API_URL ?? '';
  const isLocalApiInBuild = command === 'build' && /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(effectiveApiUrl.trim());

  return {
    plugins: [react(), localAssessmentApi(), productionCspPlugin()],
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
