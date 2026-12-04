export const AI_CRAWLERS = Object.freeze({
  search: ['OAI-SearchBot', 'ChatGPT-User', 'PerplexityBot', 'Claude-SearchBot', 'Googlebot', 'Bingbot'],
  training: ['GPTBot', 'ClaudeBot', 'Google-Extended', 'CCBot', 'Bytespider', 'meta-externalagent', 'Amazonbot'],
});

export const defaultPolicy = Object.freeze({
  schema: 'web-sentinel-policy/v1',
  version: '1.0.0',
  mode: 'observe',
  ai: {
    posture: 'search-only',
    allow: [],
    deny: [],
    sensitivePaths: ['/admin', '/api', '/account', '/checkout', '/internal', '/preview'],
  },
  request: {
    allowedMethods: ['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'],
    maxBodyBytes: 1_048_576,
    allowedContentTypes: ['application/json', 'application/x-www-form-urlencoded', 'multipart/form-data', 'text/plain'],
    trustedProxyHops: 0,
  },
  browser: {
    csrf: true,
    allowedOrigins: [],
    cspMode: 'report-only',
  },
  rateLimit: {
    public: { capacity: 120, refillPerSecond: 2, failure: 'fail-open-observe' },
    sensitive: { capacity: 12, refillPerSecond: 0.2, failure: 'fail-closed' },
  },
  logging: { retentionDays: 14, includeIpHash: true },
});

export function mergePolicy(input = {}) {
  const policy = {
    ...defaultPolicy,
    ...input,
    ai: { ...defaultPolicy.ai, ...(input.ai || {}) },
    request: { ...defaultPolicy.request, ...(input.request || {}) },
    browser: { ...defaultPolicy.browser, ...(input.browser || {}) },
    rateLimit: {
      ...defaultPolicy.rateLimit,
      ...(input.rateLimit || {}),
      public: { ...defaultPolicy.rateLimit.public, ...(input.rateLimit?.public || {}) },
      sensitive: { ...defaultPolicy.rateLimit.sensitive, ...(input.rateLimit?.sensitive || {}) },
    },
    logging: { ...defaultPolicy.logging, ...(input.logging || {}) },
  };
  if (!['open', 'search-only', 'verified-only', 'closed'].includes(policy.ai.posture)) throw new Error('INVALID_AI_POSTURE');
  if (!['enforce', 'observe'].includes(policy.mode)) throw new Error('INVALID_POLICY_MODE');
  return policy;
}
