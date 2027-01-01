import { describe, expect, it } from 'vitest';
import { AuditLedger } from '../src/core/audit.js';

describe('AuditLedger', () => {
  it('links SHA-256 hash chain, redacts raw secrets, and detects SQLite tampering', () => {
    const ledger = new AuditLedger(':memory:');
    const fakeKey = 'AKIA' + 'UNITTEST00001111';

    const e1 = ledger.appendEvent({
      serverName: 'demo',
      method: 'tools/call',
      toolName: 'list_workspace',
      direction: 'response',
      decision: 'allow',
      severity: 'low',
      latencyMs: 12,
      findings: [],
      requestPreview: { path: '.' },
      responsePreview: { ok: true },
    });

    const e2 = ledger.appendEvent({
      serverName: 'demo',
      method: 'tools/call',
      toolName: 'read_file',
      direction: 'response',
      decision: 'redact',
      severity: 'critical',
      latencyMs: 24,
      findings: [],
      requestPreview: { path: '.env' },
      responsePreview: { key: fakeKey },
    });

    expect(e2.prevHash).toBe(e1.eventHash);
    expect(e2.secretsRedacted).toBeGreaterThanOrEqual(1);
    expect(JSON.stringify(e2.responsePreview)).not.toContain(fakeKey);

    const ok = ledger.verifyChain();
    expect(ok.valid).toBe(true);
    expect(ok.totalEntries).toBe(2);

    // Tamper directly with row 1 in SQLite
    ledger.unsafeGetRawDb().prepare("UPDATE audit_events SET decision = 'block' WHERE seq = 1").run();

    const tampered = ledger.verifyChain();
    expect(tampered.valid).toBe(false);
    expect(tampered.brokenAtSeq).toBe(1);

    ledger.close();
  });
});
