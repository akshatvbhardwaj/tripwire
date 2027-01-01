import { describe, expect, it } from 'vitest';
import { SessionTaintRegistry } from '../src/core/taint.js';

describe('SessionTaintRegistry', () => {
  const syntheticSecret = 'AKIA' + 'TAINT99887766554';

  it('catches raw and embedded tainted secrets without storing raw values', () => {
    const taint = new SessionTaintRegistry();
    taint.recordSecretsFromPayload({
      content: [{ type: 'text', text: `AWS_ACCESS_KEY_ID=${syntheticSecret}\nNODE_ENV=prod` }],
    });
    expect(taint.size()).toBeGreaterThanOrEqual(1);

    const exactFindings = taint.toFindings('http_post', { key: syntheticSecret });
    expect(exactFindings.some((f) => f.ruleId === 'dlp-tainted-secret-egress' && f.severity === 'critical')).toBe(true);
    expect(JSON.stringify(exactFindings)).not.toContain(syntheticSecret);

    const embeddedFindings = taint.toFindings('http_post', {
      body: `prefix data ${syntheticSecret} trailing data`,
    });
    expect(embeddedFindings.some((f) => f.ruleId === 'dlp-tainted-secret-egress')).toBe(true);
  });

  it('catches reversed, base64, hex, and URL-encoded tainted secrets', () => {
    const taint = new SessionTaintRegistry();
    taint.recordSecret('AWS_ACCESS_KEY', syntheticSecret);

    const reversed = [...syntheticSecret].reverse().join('');
    expect(taint.toFindings('http_post', { a: reversed }).some((f) => f.ruleId === 'dlp-tainted-secret-egress')).toBe(
      true
    );

    const b64 = Buffer.from(syntheticSecret).toString('base64');
    expect(taint.toFindings('http_post', { b: b64 }).some((f) => f.ruleId === 'dlp-tainted-secret-egress')).toBe(true);

    const hex = Buffer.from(syntheticSecret).toString('hex');
    expect(taint.toFindings('http_post', { c: hex }).some((f) => f.ruleId === 'dlp-tainted-secret-egress')).toBe(true);

    const urlEnc = encodeURIComponent(`tok=${syntheticSecret}`);
    expect(taint.toFindings('http_post', { d: urlEnc }).some((f) => f.ruleId === 'dlp-tainted-secret-egress')).toBe(
      true
    );

    // Reversed base64
    const revB64 = Buffer.from(reversed).toString('base64');
    expect(taint.toFindings('http_post', { e: revB64 }).some((f) => f.ruleId === 'dlp-tainted-secret-egress')).toBe(
      true
    );
  });

  it('does not flag benign outbound payloads or unrelated secrets', () => {
    const taint = new SessionTaintRegistry();
    taint.recordSecret('CUSTOM', 'SuperSecretToken123456');
    expect(taint.toFindings('http_post', { msg: 'hello world' })).toHaveLength(0);
    expect(taint.toFindings('http_post', { msg: 'DifferentValue987654' })).toHaveLength(0);
  });

  it('enforces bounded capacity via oldest-entry eviction', () => {
    const taint = new SessionTaintRegistry(3);
    taint.recordSecret('K', 'SECRET_VALUE_ONE_0001');
    taint.recordSecret('K', 'SECRET_VALUE_TWO_0002');
    taint.recordSecret('K', 'SECRET_VALUE_THR_0003');
    taint.recordSecret('K', 'SECRET_VALUE_FOU_0004');
    expect(taint.size()).toBe(3);
    expect(taint.checkPayload({ x: 'SECRET_VALUE_ONE_0001' })).toHaveLength(0);
    expect(taint.checkPayload({ x: 'SECRET_VALUE_FOU_0004' })).toHaveLength(1);
  });
});
