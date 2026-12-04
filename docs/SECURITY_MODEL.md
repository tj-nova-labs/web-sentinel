# Security model

## Trust boundaries

- The core never trusts `X-Forwarded-For`, `X-Real-IP` or arbitrary client headers as identity.
- Node defaults to the direct socket address. Deployments behind a known proxy must inject a site-specific `getClientKey` after configuring and verifying trusted hops.
- Node enforcement requires an explicit rate store. Its body inspection expects parsed `req.body` or an injected `getBody`; unknown chunked bodies fail closed.
- Next.js and Cloudflare enforcement refuse startup unless both a shared rate store and trusted client-key provider are injected. Their Fetch request bodies are read through the same bounded reader.
- `verified-only` AI crawler mode requires an injected official-IP/signature verifier. User-Agent classification alone never proves identity.

## Data handling

- Request bodies are inspected only up to the configured byte limit and are not persisted by the core.
- Audit events contain method, host, redacted path, hashed client key, action and reason codes.
- Authorization, cookies, tokens, passwords, API keys and matching query parameters are redacted.
- This project performs no outbound URL fetching, so it exposes no SSRF-capable fetch surface.

## Rollout

- Default mode is `observe` to measure compatibility before enforcement. Observe mode may use bounded in-memory storage; it is never represented as a global edge limit.
- High-risk sites must inject shared rate storage and verified platform identity functions.
- Generated provider rules remain plans until separately reviewed and deployed.
- Install into a staging copy of the site first, with its own probes and a rollback plan.

## Residual risk

The layer cannot prevent compromised administrator accounts, vulnerable upstream dependencies, origin bypass around the edge, logic flaws inside protected applications, denial attacks beyond provider capacity, or unknown vulnerabilities. Continuous patching, backups, production WAF, least privilege, monitoring and incident response remain required.
