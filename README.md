<p align="center"><img src="docs/header.png" alt="web-sentinel" width="100%"></p>

<p align="center"><b>One auditable policy for AI crawlers, hostile requests, rate abuse and security headers, enforced the same way on Node, Next.js, Cloudflare Workers and Nginx. Observe first, enforce later; every verdict carries a reason code.</b></p>

<p align="center"><a href="https://github.com/tj-nova-labs/web-sentinel/actions/workflows/ci.yml"><img src="https://github.com/tj-nova-labs/web-sentinel/actions/workflows/ci.yml/badge.svg" alt="CI"></a></p>

<p align="center"><a href="#quick-start">Quick start</a> · <a href="#policy">Policy</a> · <a href="#adapters">Adapters</a> · <a href="#how-it-compares">Compare</a> · <a href="#faq">FAQ</a> · <a href="README.zh-CN.md">中文</a></p>

## Quick start

```bash
npm install github:tj-nova-labs/web-sentinel
```

```js
import express from 'express';
import { createNodeMiddleware } from '@tj-nova-ltd/web-sentinel/node';

const app = express();
// observe: nothing is blocked, every would-be block is reported with its reason code
app.use(createNodeMiddleware({ mode: 'observe', ai: { posture: 'search-only' } }, { onAudit: (e) => console.log(e) }));
```

When the log is clean, enforce. Enforcement needs a rate store (in-memory below; use a shared store with several instances):

```js
import { MemoryTokenBucketStore } from '@tj-nova-ltd/web-sentinel';

app.use(createNodeMiddleware(
  { mode: 'enforce', ai: { posture: 'search-only' }, browser: { allowedOrigins: ['https://example.com'] } },
  { rateStore: new MemoryTokenBucketStore() },
));
```

Try the policy without a server: `npx --no-install web-sentinel simulate`. Node 20+, no runtime dependencies.

<p align="center"><img src="docs/demo.gif" alt="web-sentinel simulate: browser and AI search allowed; training crawler, SQL injection, traversal and cross-site write blocked" width="100%"></p>

## Policy

| Area | Behaviour |
|---|---|
| AI crawlers | Postures: `search-only` (answer engines yes, training crawlers no), `verified-only`, `open`, `closed`. Recognised crawlers never reach sensitive routes (`/admin`, `/api`, `/account` ...). A User-Agent is a claim, not an identity. |
| Request hygiene | Bad hosts, dangerous methods, body size, method and content-type limits. |
| Heuristic signals | SQL, command and XSS injection, path traversal and prompt-injection patterns. A second line of defence: not a replacement for parameterised queries, output encoding or a WAF. |
| Browser safety | Origin checks for state-changing requests; generated security headers (CSP report-only by default). |
| Rate abuse | Token buckets with separate public and sensitive capacities and explicit failure behaviour (`fail-open-observe` / `fail-closed`). |
| Audit | Stable reason codes, redacted headers and paths, hashed client identity; credentials are never recorded. |

`verified-only` needs a verifier you inject (for example a check of the crawler's published IP ranges or a signature); without one, named crawlers are challenged rather than trusted. See [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Adapters

| Target | Use |
|---|---|
| Node / Express | `createNodeMiddleware(policy, options)` from `@tj-nova-ltd/web-sentinel/node` |
| Next.js | `createNextSentinel(policy, options)` from `@tj-nova-ltd/web-sentinel/next` |
| Cloudflare Workers | `withSentinel(handler, policy, options)` from `@tj-nova-ltd/web-sentinel/cloudflare` |
| Static hosts | `npx --no-install web-sentinel generate policy.json out/` writes `_headers` and `robots.txt` |
| Nginx / Cloudflare | the same command writes a reviewable Nginx include and a Cloudflare plan you apply yourself |

The core and the three runtime adapters are tested to return the same verdict for the same request. A local policy console (`npm start`, http://127.0.0.1:8787) lets you edit a policy and replay attacks against it.

## How it compares

| | web-sentinel | [Arcjet](https://github.com/arcjet/arcjet-js) | [Anubis](https://github.com/TecharoHQ/anubis) | [CrowdSec](https://github.com/crowdsecurity/crowdsec) | [ai.robots.txt](https://github.com/ai-robots-txt/ai.robots.txt) | [helmet](https://github.com/helmetjs/helmet) |
|---|---|---|---|---|---|---|
| Model | policy engine in your app / edge | SDK backed by a hosted service | proof-of-work challenge proxy | log-driven detection with shared blocklists | crawler list and configs | security headers |
| AI crawler posture (search vs. training) | yes | yes | blocks scrapers | — | list-based | — |
| Injection, traversal, CSRF, rate limits | yes | yes | — | yes | — | — |
| Runs fully offline, no account | yes | — | yes | yes | yes | yes |
| Same verdicts on Node, Next, Workers | yes | yes | reverse proxy | agents and bouncers | — | Express |

## FAQ

**Is this a WAF?** No. It reduces attack surface and makes controls reviewable. Keep your dependencies updated, use a production WAF where you need one, and keep backups and an incident plan.

**Does it phone home?** No telemetry and no outbound requests. The console listens on 127.0.0.1 only.

**Will it break my site?** Start in `observe` mode: nothing is blocked, every would-be block is reported with its reason code.


## License

MIT.
