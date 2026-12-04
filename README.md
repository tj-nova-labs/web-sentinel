<p align="center"><img src="docs/hero.png" alt="web-sentinel — one policy for AI crawlers, hostile requests and rate abuse" width="100%"></p>

**One auditable policy for AI crawlers, hostile requests, rate abuse and security headers, with the same verdicts on Node, Next.js, Cloudflare Workers, Nginx and static hosts. Observe first, enforce later; every verdict carries reason codes.**

<p align="center"><a href="#quick-start">Quick start</a> · <a href="#what-it-does">What it does</a> · <a href="#adapters">Adapters</a> · <a href="#how-it-compares">Compare</a> · <a href="#faq">FAQ</a></p>

<p align="center"><img src="docs/demo.gif" alt="web-sentinel allowing a browser and an AI search crawler, blocking a training crawler, SQL injection, path traversal and a cross-site write" width="100%"></p>

## Quick start

```bash
git clone https://github.com/tj-nova-labs/web-sentinel && cd web-sentinel
npm test                    # 30 tests, no dependencies
node examples/demo.mjs      # the verdicts shown above
npm start                   # local policy console on http://127.0.0.1:1107
```

Node 20+. No runtime dependencies.

```js
import express from 'express';
import { createNodeMiddleware } from 'web-sentinel/node';

const app = express();
app.use(createNodeMiddleware({ mode: 'observe', ai: { posture: 'search-only' } }));
```

Observe mode only logs. To enforce, inject a shared rate store and a trusted client-key provider, as described in [docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md); design notes are in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

Install from GitHub with `npm install github:tj-nova-labs/web-sentinel`.

## What it does

| Area | Behaviour |
|---|---|
| AI crawlers | Postures: `search-only` (answer engines yes, training crawlers no), `verified-only`, `open`, `closed`. Recognised crawlers never reach sensitive routes (`/admin`, `/api`, `/account` ...). User-Agent is treated as a claim, not an identity. |
| Hostile requests | SQL, command and XSS injection, path traversal and prompt-injection signals; bad hosts; dangerous methods; body size, method and content-type limits. |
| Browser safety | CSRF origin checks for state-changing requests; security headers (CSP report-only by default). |
| Rate abuse | Token buckets with separate public and sensitive capacities and explicit failure behaviour (fail-open-observe / fail-closed). |
| Audit | Stable reason codes, redacted headers and paths, hashed client identity. Credentials are never recorded. |
| Rollout | `observe` mode logs what would be blocked; switch to `enforce` when the log is clean. |

## Adapters

| Target | Use |
|---|---|
| Node / Express | `createNodeMiddleware(policy)` from `web-sentinel/node` |
| Next.js | `createNextSentinel(policy)` from `web-sentinel/next` |
| Cloudflare Workers | `withSentinel(handler, policy)` from `web-sentinel/cloudflare` |
| Static hosts | `node src/cli.mjs generate policy.json out/` writes `_headers` and `robots.txt` |
| Nginx / Cloudflare | the same command writes a reviewable Nginx include and an undeployed Cloudflare plan |

The core, Node, Next and Cloudflare adapters are tested to return the same verdicts on the same requests, and a 21-request benign corpus must pass with zero false positives.

## How it compares

| | web-sentinel | Anubis | ai.robots.txt | helmet |
|---|---|---|---|---|
| Approach | policy engine and adapters | proof-of-work challenge proxy | crawler list and robots/server configs | security headers for Express |
| AI crawler posture (search vs. training) | yes | blocks scrapers | list-based | — |
| Injection, traversal, CSRF, rate limits | yes | — | — | — |
| Same verdicts across Node, Next, Workers | yes | reverse proxy | — | Express only |
| Observe-only rollout with reason codes | yes | — | — | — |

## FAQ

**Is this a WAF?** It reduces attack surface and makes controls repeatable. It does not replace updates, a production WAF, backups or incident response, and it does not promise immunity.

**Can a crawler just lie about its User-Agent?** Yes, which is why `verified-only` does not trust the User-Agent alone and why sensitive routes are protected regardless of posture.

**Will it break my site?** Start in `observe` mode: nothing is blocked, every would-be block is logged with its reason code.

**Does it phone home?** No network calls. The console listens on 127.0.0.1 only.

## License

MIT. Part of [tj-nova-labs](https://github.com/tj-nova-labs): [paipan](https://github.com/tj-nova-labs/paipan) · [claude-code-house-rules](https://github.com/tj-nova-labs/claude-code-house-rules) · [ship-gates](https://github.com/tj-nova-labs/ship-gates) · [app-review-preflight](https://github.com/tj-nova-labs/app-review-preflight).
