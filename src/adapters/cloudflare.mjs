import { evaluateRequest } from '../core/evaluate.mjs';
import { MemoryTokenBucketStore } from '../core/rate-store.mjs';
import { mergePolicy } from '../policy.mjs';
import { readBoundedBody } from '../core/bounded-body.mjs';

export function withSentinel(handler, policyInput = {}, options = {}) {
  const policy = mergePolicy(policyInput);
  if (policy.mode === 'enforce' && (!options.rateStore || !options.getClientKey)) throw new Error('CLOUDFLARE_ENFORCE_REQUIRES_SHARED_RATE_STORE_AND_TRUSTED_CLIENT_KEY');
  const rateStore = options.rateStore || new MemoryTokenBucketStore();
  return async function sentinelWorker(request, env, ctx) {
    const url = new URL(request.url), declared = Number(request.headers.get('content-length') || 0), bodyResult = await readBoundedBody(request, policy.request.maxBodyBytes), body = bodyResult.text;
    const clientKey = options.getClientKey ? await options.getClientKey(request, env) : 'edge-observe-anonymous';
    const decision = await evaluateRequest({ method: request.method, host: url.host, path: url.pathname + url.search, headers: request.headers, body, contentLength: bodyResult?.oversized ? policy.request.maxBodyBytes + 1 : declared || undefined, clientKey }, policy, { rateStore, crawlerVerified: Boolean(options.verifyCrawler && await options.verifyCrawler(request, env)) });
    if (decision.action === 'block' || decision.action === 'challenge') return Response.json({ error: 'request_rejected' }, { status: decision.status, headers: { 'X-Web-Sentinel': `${decision.action}; v=${decision.policyVersion}` } });
    const response = await handler(request, env, ctx), output = new Response(response.body, response);
    output.headers.set('X-Web-Sentinel', `${decision.action}; v=${decision.policyVersion}`);
    return output;
  };
}
