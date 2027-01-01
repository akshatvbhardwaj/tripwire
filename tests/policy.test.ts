import { describe, expect, it } from 'vitest';
import { PolicyEngine } from '../src/core/policy.js';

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
});
