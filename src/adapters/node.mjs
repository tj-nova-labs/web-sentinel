import { evaluateRequest } from '../core/evaluate.mjs';
import { MemoryTokenBucketStore } from '../core/rate-store.mjs';
import { auditEvent } from '../core/audit.mjs';
import { mergePolicy } from '../policy.mjs';

export function createNodeMiddleware(policyInput = {}, options = {}) {
  const policy = mergePolicy(policyInput);
  if (policy.mode === 'enforce' && !options.rateStore) throw new Error('NODE_ENFORCE_REQUIRES_EXPLICIT_RATE_STORE');
  const rateStore = options.rateStore || new MemoryTokenBucketStore();
  return async function webSentinel(req, res, next) {
    let bodyValue = options.getBody ? await options.getBody(req) : req.body;
    if (Buffer.isBuffer(bodyValue)) bodyValue = bodyValue.toString('utf8');
    else if (bodyValue && typeof bodyValue === 'object') { try { bodyValue = JSON.stringify(bodyValue); } catch { bodyValue = ''; } }
    else bodyValue = typeof bodyValue === 'string' ? bodyValue : '';
    const unavailableChunkedBody = !options.getBody && req.body === undefined && /chunked/i.test(String(req.headers['transfer-encoding'] || ''));
    const clientKey = options.getClientKey ? await options.getClientKey(req) : req.socket?.remoteAddress || 'node-anonymous';
    const decision = await evaluateRequest({ method: req.method, host: req.headers.host, path: req.originalUrl || req.url, headers: req.headers, body: bodyValue, contentLength: unavailableChunkedBody ? policy.request.maxBodyBytes + 1 : req.headers['content-length'], clientKey }, policy, { rateStore, crawlerVerified: Boolean(req.tjCrawlerVerified) });
    const event = auditEvent({ method: req.method, host: req.headers.host, path: req.originalUrl || req.url, clientKey }, decision, policy);
    options.onAudit?.(event);
    res.setHeader('X-Web-Sentinel', `${decision.action}; v=${decision.policyVersion}`);
    if (decision.action === 'allow' || decision.action === 'observe') return next();
    res.statusCode = decision.status;
    if (decision.retryAfter) res.setHeader('Retry-After', String(decision.retryAfter));
    res.setHeader('Content-Type', 'application/json; charset=utf-8');
    res.end(JSON.stringify({ error: 'request_rejected', requestId: event.id }));
  };
}
