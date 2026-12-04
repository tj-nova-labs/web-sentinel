import { evaluateRequest } from './core/evaluate.mjs';

// Representative requests used by `web-sentinel simulate` and examples/demo.mjs.
export const SAMPLE_REQUESTS = [
  ['browser visit', { path: '/' }],
  ['AI search crawler', { path: '/blog/launch', headers: { 'user-agent': 'OAI-SearchBot/1.0' } }],
  ['AI training crawler', { path: '/blog/launch', headers: { 'user-agent': 'GPTBot/1.2' } }],
  ['crawler on /admin', { path: '/admin/users', headers: { 'user-agent': 'PerplexityBot/1.0' } }],
  ['SQL injection', { path: "/search?q=1' UNION SELECT password FROM users--" }],
  ['path traversal', { path: '/static/../../etc/passwd' }],
  ['cross-site write', { method: 'POST', path: '/api/profile', headers: { origin: 'https://evil.example', 'content-type': 'application/json' } }],
];

export const DEMO_POLICY = { mode: 'enforce', ai: { posture: 'search-only' }, browser: { allowedOrigins: ['https://example.com'] } };

export async function simulate(policy = DEMO_POLICY, requests = SAMPLE_REQUESTS) {
  const rows = [];
  let i = 0;
  for (const [label, partial] of requests) {
    const req = { method: 'GET', host: 'example.com', ...partial, headers: { 'user-agent': 'Mozilla/5.0', ...(partial.headers || {}) }, clientKey: 'sim-' + i++ };
    const d = await evaluateRequest(req, policy);
    rows.push({ label, action: d.action, status: d.status, reasons: d.reasons || [] });
  }
  return rows;
}

export function formatRows(rows) {
  return rows.map((r) => `${r.label.padEnd(20)} ${r.action.toUpperCase().padEnd(6)} ${String(r.status).padEnd(4)} ${r.reasons.join(', ') || '-'}`).join('\n');
}
