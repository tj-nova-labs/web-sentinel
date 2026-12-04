import test from 'node:test';
import assert from 'node:assert/strict';
import { createConsoleServer } from '../src/console/server.mjs';

test('console health, static security headers and simulation API', async () => {
  const server = createConsoleServer(); await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  const port = server.address().port, base = `http://127.0.0.1:${port}`;
  try {
    const health = await fetch(base + '/api/health'); assert.equal(health.status, 200); assert.equal((await health.json()).ok, true);
    const home = await fetch(base + '/'); assert.equal(home.status, 200); assert.equal(home.headers.get('x-frame-options'), 'DENY'); assert.match(await home.text(), /WEB SENTINEL/);
    const sim = await fetch(base + '/api/simulate', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ policy: { mode: 'enforce' }, request: { method: 'GET', host: 'example.com', path: '/%2e%2e%2f.env' } }) });
    assert.equal(sim.status, 200); assert.equal((await sim.json()).decision.action, 'block');
    const missing = await fetch(base + '/missing'); assert.equal(missing.status, 404);
  } finally { await new Promise(resolve => server.close(resolve)); }
});
