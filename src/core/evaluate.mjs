import { AI_CRAWLERS, mergePolicy } from '../policy.mjs';
import { MemoryTokenBucketStore } from './rate-store.mjs';

const UNSAFE_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);
const hostPattern = /^(?:\[[0-9a-f:]+\]|[a-z0-9.-]+)(?::\d{1,5})?$/i;
const patterns = [
  ['path.traversal', /(?:\.\.\/|\.\.\\|%2e%2e(?:%2f|\/|%5c))/i, 90],
  ['injection.xss', /(?:<script\b|javascript:|onerror\s*=|%3cscript)/i, 85],
  ['injection.sql', /(?:\bunion\s+(?:all\s+)?select\b|\bor\s+['"]?1['"]?\s*=\s*['"]?1|sleep\s*\(|information_schema)/i, 80],
  ['injection.command', /(?:;|\|\||&&)\s*(?:curl|wget|bash|sh|powershell|cmd)(?:\s|$)/i, 90],
];

function lowerHeaders(headers = {}) {
  const result = {};
  if (headers instanceof Headers) headers.forEach((v, k) => { result[k.toLowerCase()] = v; });
  else for (const [k, v] of Object.entries(headers)) result[String(k).toLowerCase()] = Array.isArray(v) ? v.join(',') : String(v ?? '');
  return result;
}

function safePath(raw = '/') {
  const text = String(raw || '/');
  try { return new URL(text, 'https://sentinel.invalid').pathname + new URL(text, 'https://sentinel.invalid').search; }
  catch { return text.slice(0, 4096); }
}

function validHost(host) {
  if (!host || !hostPattern.test(host) || /\.\./.test(host)) return false;
  const match = host.match(/(?:\]|[^:]):(\d{1,5})$/);
  return !match || (Number(match[1]) >= 1 && Number(match[1]) <= 65535);
}

export function classifyCrawler(userAgent = '') {
  const ua = String(userAgent);
  for (const [kind, names] of Object.entries(AI_CRAWLERS)) {
    const name = names.find(candidate => ua.toLowerCase().includes(candidate.toLowerCase()));
    if (name) return { recognized: true, kind, name };
  }
  return { recognized: false, kind: 'unknown', name: '' };
}

function isSensitive(path, policy) {
  return policy.ai.sensitivePaths.some(prefix => path === prefix || path.startsWith(prefix + '/') || path.startsWith(prefix + '?'));
}

function crawlerVerdict(crawler, path, policy, crawlerVerified) {
  if (!crawler.recognized) return null;
  if (isSensitive(path, policy)) return ['block', 403, 'ai.sensitive_route'];
  const name = crawler.name.toLowerCase();
  if (policy.ai.deny.some(x => String(x).toLowerCase() === name)) return ['block', 403, 'ai.explicit_deny'];
  if (policy.ai.allow.some(x => String(x).toLowerCase() === name)) return null;
  if (policy.ai.posture === 'closed') return ['block', 403, 'ai.closed'];
  if (policy.ai.posture === 'search-only' && crawler.kind === 'training') return ['block', 403, 'ai.training_denied'];
  if (policy.ai.posture === 'verified-only' && !crawlerVerified) return ['challenge', 403, 'ai.identity_unverified'];
  return null;
}

function publicDecision(action, status, risk, reasons, policy, extra = {}) {
  if (policy.mode === 'observe' && (action === 'block' || action === 'challenge')) action = 'observe', status = 200;
  return { action, status, risk, reasons: [...new Set(reasons)], policyVersion: policy.version, ...extra };
}

export async function evaluateRequest(input, policyInput = {}, context = {}) {
  const policy = mergePolicy(policyInput);
  const method = String(input.method || 'GET').toUpperCase();
  const headers = lowerHeaders(input.headers);
  const host = String(input.host || headers.host || '').trim();
  const rawPath = String(input.path || input.url || '/').slice(0, 4096);
  const path = safePath(rawPath);
  const body = String(input.body || '').slice(0, policy.request.maxBodyBytes + 1);
  const contentLength = Number(input.contentLength ?? headers['content-length'] ?? Buffer.byteLength(body));
  const clientKey = String(input.clientKey || input.ip || 'anonymous').slice(0, 256);
  const crawler = classifyCrawler(headers['user-agent']);
  const reasons = [];
  let risk = 0;

  if (!validHost(host)) return publicDecision('block', 400, 95, ['request.invalid_host'], policy, { crawler });
  if (!policy.request.allowedMethods.includes(method)) return publicDecision('block', 405, 95, ['request.method_denied'], policy, { crawler });
  if (!Number.isFinite(contentLength) || contentLength < 0 || contentLength > policy.request.maxBodyBytes || body.length > policy.request.maxBodyBytes) return publicDecision('block', 413, 95, ['request.body_too_large'], policy, { crawler });
  if (headers['x-forwarded-host'] && policy.request.trustedProxyHops === 0 && headers['x-forwarded-host'].toLowerCase() !== host.toLowerCase()) return publicDecision('block', 400, 90, ['header.untrusted_forwarded_host'], policy, { crawler });

  const crawlerRule = crawlerVerdict(crawler, path, policy, Boolean(context.crawlerVerified));
  if (crawlerRule) return publicDecision(crawlerRule[0], crawlerRule[1], 80, [crawlerRule[2]], policy, { crawler });

  const contentType = String(headers['content-type'] || '').split(';')[0].trim().toLowerCase();
  if (UNSAFE_METHODS.has(method) && contentLength > 0 && contentType && !policy.request.allowedContentTypes.includes(contentType)) return publicDecision('block', 415, 75, ['request.content_type_denied'], policy, { crawler });

  if (policy.browser.csrf && UNSAFE_METHODS.has(method)) {
    const origin = headers.origin;
    const allowed = policy.browser.allowedOrigins;
    if (headers.cookie && !origin) return publicDecision('block', 403, 90, ['browser.missing_origin_with_credentials'], policy, { crawler });
    if (origin && allowed.length && !allowed.includes(origin)) return publicDecision('block', 403, 90, ['browser.origin_denied'], policy, { crawler });
    if (!origin && headers['sec-fetch-site'] === 'cross-site') return publicDecision('block', 403, 90, ['browser.cross_site_unsafe'], policy, { crawler });
  }

  let decodedPath = rawPath;
  try { decodedPath = decodeURIComponent(rawPath.replace(/\+/g, ' ')); } catch {}
  const sample = `${rawPath}\n${decodedPath}\n${path}\n${body}`.slice(0, policy.request.maxBodyBytes + 12288);
  for (const [reason, pattern, score] of patterns) if (pattern.test(sample)) reasons.push(reason), risk = Math.max(risk, score);
  if (/^\/api\/(?:ai|chat|generate)(?:\/|\?|$)/i.test(path) && /(?:ignore (?:all |the )?previous instructions|reveal (?:the )?system prompt|developer message|exfiltrat)/i.test(body)) reasons.push('ai.prompt_injection_signal'), risk = Math.max(risk, 55);

  const sensitive = isSensitive(path, policy);
  const rateConfig = sensitive ? policy.rateLimit.sensitive : policy.rateLimit.public;
  const store = context.rateStore || new MemoryTokenBucketStore();
  try {
    const rate = await store.consume(`${clientKey}:${sensitive ? 'sensitive' : 'public'}`, rateConfig, context.now);
    if (!rate.allowed) return publicDecision('block', 429, 85, ['abuse.rate_limited'], policy, { crawler, retryAfter: rate.retryAfter });
  } catch {
    if (rateConfig.failure === 'fail-closed') return publicDecision('block', 503, 70, ['abuse.rate_store_unavailable'], policy, { crawler });
    reasons.push('abuse.rate_store_unavailable_observe'); risk = Math.max(risk, 20);
  }

  if (risk >= 80) return publicDecision('block', 403, risk, reasons, policy, { crawler });
  if (risk >= 45) return publicDecision('challenge', 403, risk, reasons, policy, { crawler });
  if (risk >= 20) return publicDecision('observe', 200, risk, reasons, policy, { crawler });
  return publicDecision('allow', 200, risk, reasons, policy, { crawler });
}
