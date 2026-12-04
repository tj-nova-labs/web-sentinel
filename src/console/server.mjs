import http from 'node:http';
import { readFile } from 'node:fs/promises';
import { dirname, extname, isAbsolute, join, normalize, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { evaluateRequest } from '../core/evaluate.mjs';
import { MemoryTokenBucketStore } from '../core/rate-store.mjs';
import { generateBundle } from '../generators.mjs';

const root = normalize(join(dirname(fileURLToPath(import.meta.url)), 'public'));
const port = Number(process.env.WEB_SENTINEL_PORT || 8787);
const rateStore = new MemoryTokenBucketStore();
const mime = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml' };
const responseHeaders = {
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
  'Content-Security-Policy': "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};

function json(res, status, value) { res.writeHead(status, { ...responseHeaders, 'Content-Type': 'application/json; charset=utf-8' }); res.end(JSON.stringify(value)); }
async function body(req) {
  let text = '';
  for await (const chunk of req) { text += chunk; if (text.length > 262_144) throw Object.assign(new Error('REQUEST_TOO_LARGE'), { status: 413 }); }
  try { return JSON.parse(text || '{}'); } catch { throw Object.assign(new Error('INVALID_JSON'), { status: 400 }); }
}

export function createConsoleServer() {
  return http.createServer(async (req, res) => {
    try {
      const requestUrl = new URL(req.url, 'http://127.0.0.1');
      if (requestUrl.pathname === '/api/health') return json(res, 200, { ok: true, service: 'Web Sentinel', boundary: '127.0.0.1' });
      if (requestUrl.pathname === '/api/simulate' && req.method === 'POST') {
        const payload = await body(req);
        const decision = await evaluateRequest(payload.request || {}, payload.policy || {}, { rateStore, crawlerVerified: Boolean(payload.crawlerVerified) });
        return json(res, 200, { decision });
      }
      if (requestUrl.pathname === '/api/generate' && req.method === 'POST') {
        const payload = await body(req), bundle = generateBundle(payload.policy || {});
        return json(res, 200, bundle);
      }
      if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'METHOD_NOT_ALLOWED' });
      const rel = requestUrl.pathname === '/' ? 'index.html' : decodeURIComponent(requestUrl.pathname).replace(/^\/+/, '');
      const file = resolve(root, rel), boundary = relative(root, file);
      if (boundary.startsWith('..') || isAbsolute(boundary)) return json(res, 403, { error: 'FORBIDDEN' });
      const data = await readFile(file);
      res.writeHead(200, { ...responseHeaders, 'Content-Type': mime[extname(file)] || 'application/octet-stream' });
      if (req.method === 'HEAD') return res.end();
      res.end(data);
    } catch (error) { json(res, error.status || (error.code === 'ENOENT' ? 404 : 500), { error: error.message || 'INTERNAL_ERROR' }); }
  });
}

if (process.argv[1] && fileURLToPath(import.meta.url) === normalize(process.argv[1])) {
  createConsoleServer().listen(port, '127.0.0.1', () => console.log(`Web Sentinel: http://127.0.0.1:${port}/`));
}
