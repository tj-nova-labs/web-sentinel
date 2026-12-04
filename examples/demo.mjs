// Evaluate a handful of real-world requests against the default policy in enforce mode.
// Run: node examples/demo.mjs
import { evaluateRequest } from '../src/index.mjs';

const policy = { mode: 'enforce', ai: { posture: 'search-only' }, browser: { allowedOrigins: ['https://example.com'] } };
const base = { method: 'GET', host: 'example.com', path: '/', headers: { 'user-agent': 'Mozilla/5.0' } };
const cases = [
  ['browser visit', base],
  ['AI search crawler', { ...base, path: '/blog/launch', headers: { 'user-agent': 'OAI-SearchBot/1.0' } }],
  ['AI training crawler', { ...base, path: '/blog/launch', headers: { 'user-agent': 'GPTBot/1.2' } }],
  ['crawler on /admin', { ...base, path: '/admin/users', headers: { 'user-agent': 'PerplexityBot/1.0' } }],
  ['SQL injection', { ...base, path: "/search?q=1' UNION SELECT password FROM users--" }],
  ['path traversal', { ...base, path: '/static/../../etc/passwd' }],
  ['cross-site write', { ...base, method: 'POST', path: '/api/profile', headers: { 'user-agent': 'Mozilla/5.0', origin: 'https://evil.example', 'content-type': 'application/json' } }],
];
let i = 0;
for (const [label, req] of cases) {
  const d = await evaluateRequest({ ...req, clientKey: 'demo-' + i++ }, policy);
  const verdict = d.action.toUpperCase().padEnd(9);
  console.log(`${label.padEnd(20)} ${verdict} ${String(d.status).padEnd(4)} ${(d.reasons || []).join(', ') || '-'}`);
}
