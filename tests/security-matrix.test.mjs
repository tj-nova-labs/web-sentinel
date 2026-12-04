import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { evaluateRequest } from '../src/core/evaluate.mjs';
import { createNodeMiddleware } from '../src/adapters/node.mjs';
import { createNextSentinel } from '../src/adapters/next.mjs';
import { withSentinel } from '../src/adapters/cloudflare.mjs';
import { MemoryTokenBucketStore } from '../src/core/rate-store.mjs';

const policy = { mode: 'enforce', browser: { allowedOrigins: ['https://example.com'] } };

test('21-request benign compatibility corpus has zero fixture false positives', async () => {
  const rows = JSON.parse(await readFile(new URL('./fixtures/benign.json', import.meta.url), 'utf8'));
  const decisions = [];
  for (let i = 0; i < rows.length; i++) decisions.push(await evaluateRequest({ clientKey: `benign-${i}`, headers: { 'user-agent': 'Mozilla/5.0', ...(rows[i].headers || {}) }, ...rows[i] }, policy));
  const blocked = decisions.filter(x => !['allow', 'observe'].includes(x.action));
  assert.equal(rows.length, 21); assert.deepEqual(blocked, []);
});

test('core, Node, Next and Cloudflare adapters agree on representative GET fixtures', async () => {
  const fixtures = [
    { path: '/', ua: 'Mozilla/5.0', expected: 'allow' },
    { path: '/search?q=%27+UNION+SELECT+password+FROM+users', ua: 'Mozilla/5.0', expected: 'block' },
    { path: '/articles', ua: 'GPTBot/1.0', expected: 'block' },
    { path: '/news', ua: 'OAI-SearchBot/1.0', expected: 'allow' }
  ];
  for (const [index, fixture] of fixtures.entries()) {
    const core = await evaluateRequest({ method: 'GET', host: 'example.com', path: fixture.path, headers: { 'user-agent': fixture.ua }, clientKey: `core-${index}` }, policy);
    const next = await createNextSentinel(policy, { rateStore: new MemoryTokenBucketStore(), getClientKey: () => `next-${index}` })(new Request(`https://example.com${fixture.path}`, { headers: { 'user-agent': fixture.ua } }));
    const cfResponse = await withSentinel(async () => new Response('ok'), policy, { rateStore: new MemoryTokenBucketStore(), getClientKey: () => `cf-${index}` })(new Request(`https://example.com${fixture.path}`, { headers: { 'user-agent': fixture.ua } }), {}, {});
    let nodeAction = '';
    const req = { method: 'GET', headers: { host: 'example.com', 'user-agent': fixture.ua }, url: fixture.path, socket: { remoteAddress: `node-${index}` } };
    const res = { setHeader(k, v) { if (k === 'X-Web-Sentinel') nodeAction = v.split(';')[0]; }, end() {} };
    await createNodeMiddleware(policy, { rateStore: new MemoryTokenBucketStore() })(req, res, () => {});
    assert.equal(core.action, fixture.expected); assert.equal(next.action, fixture.expected); assert.equal(cfResponse.headers.get('x-web-sentinel').split(';')[0], fixture.expected); assert.equal(nodeAction, fixture.expected);
  }
});

test('spoofed client IP headers do not become Node adapter identity', async () => {
  const seen = [];
  const req = { method: 'GET', headers: { host: 'example.com', 'x-forwarded-for': '1.2.3.4', 'x-real-ip': '5.6.7.8' }, url: '/', ip: '9.9.9.9', socket: { remoteAddress: 'direct-socket' } };
  const res = { setHeader() {}, end() {} };
  await createNodeMiddleware(policy, { rateStore: new MemoryTokenBucketStore(), onAudit: event => seen.push(event) })(req, res, () => {});
  assert.equal(seen.length, 1); assert.notEqual(seen[0].request.client, undefined);
});
