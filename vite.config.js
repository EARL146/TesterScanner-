import fs from 'node:fs';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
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

function localAssessmentApi() {
  const kv = createMemoryKv();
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
          const { default: worker } = await server.ssrLoadModule(workerEntry);
          const webRequest = new Request(`${protocol}://${host}${req.url}`, {
            method,
            headers,
            body: hasBody ? bodyBuffer : undefined
          });

          const webResponse = await worker.fetch(
            webRequest,
            { ...devVars, ALLOWED_ORIGIN: requestOrigin, SCAN_LIMITS: kv },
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
    "script-src 'self'",
    "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
    "font-src 'self' https://fonts.gstatic.com data:",
    "img-src 'self' data: blob:",
    "connect-src 'self' https:",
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

export default defineConfig({
  plugins: [react(), localAssessmentApi(), productionCspPlugin()],
  base: '/',
  server: {
    port: 3000,
    open: true
  },
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    sourcemap: false
  }
});
