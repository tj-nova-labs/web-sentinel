# Web Sentinel — Architecture V1

## Components

```text
Policy JSON
   │
   ├── Core evaluator ──> allow / observe / challenge / block + reason codes
   │       ├── request normalization
   │       ├── AI crawler classification
   │       ├── abuse and injection signals
   │       └── pluggable rate-limit store
   │
   ├── Runtime adapters
   │       ├── Node/Express middleware
   │       ├── Next.js middleware helper
   │       └── Cloudflare Worker/Pages wrapper
   │
   ├── Config generators
   │       ├── static _headers
   │       ├── robots.txt AI policy
   │       ├── nginx include
   │       └── Cloudflare configuration plan
   │
   └── Local console/API
           ├── policy editor
           ├── attack simulator
           ├── bundle export
           └── evidence report
```

## Decision contract

Input is a normalized metadata object: request ID, timestamp, method, scheme, host, path, headers, content length and client address. Bodies are inspected only up to the configured byte limit and are never written to logs.

Output:

```json
{
  "action": "allow|observe|challenge|block",
  "status": 200,
  "risk": 0,
  "reasons": [],
  "policyVersion": "1.0.0"
}
```

Block decisions use stable machine reason codes. Adapters add a correlation ID and a generic public response. Detailed evidence remains local and redacted.

## AI crawler policy

- `open`: recognized search and training crawlers may read public routes.
- `search-only`: recognized AI search/index crawlers may read public routes; training-oriented crawlers are denied.
- `verified-only`: named crawler user agents must also pass provider-IP verification supplied by the edge adapter; otherwise challenge/deny.
- `closed`: all recognized AI crawlers denied except explicit allowlist.
- Sensitive routes (`/admin`, `/api`, `/account`, `/checkout`, preview and internal paths) are denied to crawlers in every mode.

User-Agent is classification evidence, never identity proof by itself.

## Security controls

- Fail closed on malformed host, conflicting forwarding headers and forbidden methods.
- Configurable body limit and content-type allowlist.
- Route-specific token buckets through an injected storage interface.
- Origin/CSRF enforcement on unsafe browser methods.
- High-confidence pattern groups with bounded scoring; one weak pattern does not create a false block.
- Redacted structured audit events with retention controls.
- Security headers generated per site; CSP starts report-only when third-party dependencies are unknown.

## Failure model

- Missing policy: reject startup in enforcement mode.
- Rate store unavailable: route policy selects `fail-open-observe` or `fail-closed`; auth/admin defaults closed.
- Unknown adapter capability: emit `UNSUPPORTED`, never claim protection.
- Edge-provider-only features: generated as an explicit deployment plan, not marked active locally.

## Evidence and rollback

- Each bundle includes policy hash, generator version, adapter matrix and probe results.
- Install into a copy of the site first and probe it before production.
- Rollback means removing the adapter entrypoint and restoring the prior headers/proxy include from its recorded hash.
- Production deployment, DNS, Cloudflare account changes and secrets require separate authorization.

