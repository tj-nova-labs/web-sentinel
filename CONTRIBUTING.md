# Contributing

1. **Every new signal needs two tests**: a hostile request it must block in `enforce` mode, and benign requests (add them to `tests/fixtures/benign.json`) it must leave alone. False positives make people turn protection off.
2. **Adapters must agree.** If you change the core, the adapter-consistency test must still show identical verdicts for Node, Next.js and Cloudflare.
3. **Reason codes are an API.** Add new ones; do not rename existing ones.
4. No runtime dependencies. Node 20+.
5. Run `npm test` and `node examples/demo.mjs` before opening a PR.

Wanted: a Redis / Durable Objects rate store, provider IP verification helpers for `verified-only`, a Fastify adapter, more benign corpus entries.
