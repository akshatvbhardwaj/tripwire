import { describe, expect, it } from 'vitest';
import {
  PolicyEngine,
  validatePolicyPatch,
  validateUpstreamUrl,
  validateWebhookUrl,
} from '../src/core/policy.js';

describe('PolicyEngine', () => {
  it('enforces quarantine, explicit rules, and mode precedence', () => {
    const engine = new PolicyEngine(null, { mode: 'balanced' });

    // Clean read allowed in balanced
    expect(engine.evaluate('docs', 'read_file', []).action).toBe('allow');

    // Destructive verb paused in balanced
    expect(engine.evaluate('shell', 'run_shell', []).action).toBe('ask');

    // Strict pauses even clean reads
    engine.update({ mode: 'strict' });
    expect(engine.evaluate('docs', 'read_file', []).action).toBe('ask');

    // Explicit allow lets clean read pass in strict
    engine.addRule('docs', 'read_file', 'allow');
    expect(engine.evaluate('docs', 'read_file', []).action).toBe('allow');

    // Quarantine overrides explicit allow
    expect(engine.evaluate('docs', 'read_file', [], true).action).toBe('block');

    // Monitor logs without pausing
    engine.update({ mode: 'monitor' });
    expect(engine.evaluate('shell', 'run_shell', []).action).toBe('allow');
  });

  it('defaults sanitizePromptInjection to true and clears webhookUrl cleanly', () => {
    const engine = new PolicyEngine(null);
    expect(engine.get().sanitizePromptInjection).toBe(true);
    engine.update({ webhookUrl: 'https://alerts.example.com/hook' });
    expect(engine.get().webhookUrl).toBe('https://alerts.example.com/hook');
    engine.update({ webhookUrl: undefined });
    expect(engine.get().webhookUrl).toBeUndefined();
  });

  it('validates webhookUrl and httpUpstreams against SSRF and protocol downgrade', () => {
    expect(validateWebhookUrl('https://hooks.slack.com/services/T/B/X').ok).toBe(true);
    expect(validateWebhookUrl('http://127.0.0.1:9999/hook').ok).toBe(true);
    expect(validateWebhookUrl('http://localhost:8080/hook').ok).toBe(true);
    expect(validateWebhookUrl('http://[::1]:8080/hook').ok).toBe(true);

    expect(validateWebhookUrl('http://example.com/hook').ok).toBe(false);
    expect(validateWebhookUrl('http://169.254.169.254/latest/meta-data/').ok).toBe(false);
    expect(validateWebhookUrl('https://metadata.google.internal/computeMetadata/v1/').ok).toBe(false);
    expect(validateWebhookUrl('http://0.0.0.0:8080/').ok).toBe(false);
    expect(validateWebhookUrl('file:///etc/passwd').ok).toBe(false);

    expect(validateUpstreamUrl('http://169.254.169.254/latest/meta-data/').ok).toBe(false);
    expect(validateUpstreamUrl('http://[::ffff:169.254.169.254]/').ok).toBe(false);
    expect(validateUpstreamUrl('http://metadata.google.internal/').ok).toBe(false);
    expect(validateUpstreamUrl('ftp://evil.example/').ok).toBe(false);
    expect(validateUpstreamUrl('http://127.0.0.1:3001/mcp').ok).toBe(true);
  });

  it('rejects invalid policy patches with descriptive errors', () => {
    expect(validatePolicyPatch(null).ok).toBe(false);
    expect(validatePolicyPatch([]).ok).toBe(false);
    expect(validatePolicyPatch({ mode: 'yolo' }).ok).toBe(false);
    expect(validatePolicyPatch({ breakpointTimeoutMs: 100 }).ok).toBe(false);
    expect(validatePolicyPatch({ breakpointTimeoutMs: 999_999 }).ok).toBe(false);
    expect(validatePolicyPatch({ dlpRedaction: 'yes' }).ok).toBe(false);
    expect(validatePolicyPatch({ sanitizePromptInjection: 1 }).ok).toBe(false);
    expect(validatePolicyPatch({ rules: [{ server: '', tool: '*', action: 'allow' }] }).ok).toBe(false);
    expect(validatePolicyPatch({ rules: [{ server: '*', tool: '*', action: 'permit' }] }).ok).toBe(false);
    const valid = validatePolicyPatch({
      mode: 'strict',
      breakpointTimeoutMs: 30_000,
      sanitizePromptInjection: false,
      webhookUrl: 'https://alerts.example.com/hook',
      rules: [{ server: 'docs', tool: 'read_*', action: 'allow' }],
    });
    expect(valid.ok).toBe(true);
  });
});
