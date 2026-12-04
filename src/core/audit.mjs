import { createHash, randomUUID } from 'node:crypto';

const secretName = /authorization|cookie|token|secret|password|api[-_]?key|session/i;
export function redactHeaders(headers = {}) {
  return Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), secretName.test(key) ? '[REDACTED]' : String(value).slice(0, 512)]));
}
export function hashClient(value, salt = 'web-sentinel') { return createHash('sha256').update(`${salt}:${value}`).digest('hex').slice(0, 20); }
export function redactPath(value = '/') {
  try {
    const url = new URL(String(value), 'https://sentinel.invalid');
    for (const key of [...url.searchParams.keys()]) if (secretName.test(key)) url.searchParams.set(key, '[REDACTED]');
    return (url.pathname + url.search).slice(0, 2048);
  } catch { return String(value).replace(/([?&](?:token|key|secret|password|session)=)[^&]*/gi, '$1[REDACTED]').slice(0, 2048); }
}
export function auditEvent(input, decision, policy) {
  return {
    schema: 'web-sentinel-audit/v1',
    id: randomUUID(),
    at: new Date().toISOString(),
    request: { method: input.method, host: input.host, path: redactPath(input.path || '/'), client: policy.logging.includeIpHash ? hashClient(input.clientKey || input.ip || 'anonymous') : undefined },
    decision: { action: decision.action, status: decision.status, risk: decision.risk, reasons: decision.reasons, policyVersion: decision.policyVersion },
  };
}
