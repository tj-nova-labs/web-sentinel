import { evaluateRequest } from '../core/evaluate.mjs';
import { MemoryTokenBucketStore } from '../core/rate-store.mjs';
import { mergePolicy } from '../policy.mjs';
import { readBoundedBody } from '../core/bounded-body.mjs';

export function createNextSentinel(policyInput = {}, options = {}) {
  const policy = mergePolicy(policyInput);
  if (policy.mode === 'enforce' && (!options.rateStore || !options.getClientKey)) throw new Error('NEXT_ENFORCE_REQUIRES_SHARED_RATE_STORE_AND_TRUSTED_CLIENT_KEY');
  const rateStore = options.rateStore || new MemoryTokenBucketStore();
  return async function sentinelNext(request) {
    const url = request.nextUrl || new URL(request.url);
    const declared = Number(request.headers.get('content-length') || 0), bodyResult = await readBoundedBody(request, policy.request.maxBodyBytes);
    const clientKey = options.getClientKey ? await options.getClientKey(request) : 'next-observe-anonymous';
    const decision = await evaluateRequest({ method: request.method, host: url.host, path: url.pathname + url.search, headers: request.headers, body: bodyResult.text, contentLength: bodyResult.oversized ? policy.request.maxBodyBytes + 1 : declared || undefined, clientKey }, policy, { ...options, rateStore });
    return decision;
  };
}
