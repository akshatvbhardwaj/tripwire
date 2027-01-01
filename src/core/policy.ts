import crypto from 'node:crypto';
import fs from 'node:fs';
import { getPolicyPath, writeFileAtomic } from './paths.js';
import type { PolicyConfig, RuleAction, ThreatFinding, ToolRule } from './types.js';

export const DEFAULT_PROTECTED_PATHS = [
  '.env',
  '.env.*',
  '.ssh',
  'id_rsa',
  'id_ed25519',
  '.aws/credentials',
  '/etc/passwd',
  '/etc/shadow',
  'mcp_config.json',
  'claude_desktop_config.json',
  '.tripwire',
];

const DESTRUCTIVE_TOOL_VERBS =
  /(?:^|[_-])(delete|remove|rm|drop|truncate|destroy|exec|shell|bash|run_command|run_shell|eval|http_post|post|upload|send_email|send_message|deploy|push)(?:$|[_-])/i;

export function createDefaultPolicy(): PolicyConfig {
  return {
    mode: 'balanced',
    dlpRedaction: true,
    blockOnCritical: false,
    blockPromptInjection: true,
    autoQuarantineRugPulls: true,
    breakpointTimeoutMs: 120_000,
    protectedPaths: [...DEFAULT_PROTECTED_PATHS],
    rules: [],
    httpUpstreams: {},
  };
}

function matchesPattern(value: string, pattern: string): boolean {
  if (pattern === '*') return true;
  if (pattern.endsWith('*')) {
    return value.toLowerCase().startsWith(pattern.slice(0, -1).toLowerCase());
  }
  return value.toLowerCase() === pattern.toLowerCase();
}

export interface PolicyVerdict {
  action: RuleAction;
  reason: string;
  ruleMatched?: string;
}

export class PolicyEngine {
  private config: PolicyConfig;
  private readonly filePath: string | null;

  constructor(filePath: string | null = getPolicyPath(), initial?: Partial<PolicyConfig>) {
    this.filePath = filePath;
    this.config = { ...createDefaultPolicy(), ...initial };
    this.load();
  }

  load(): void {
    if (!this.filePath || !fs.existsSync(this.filePath)) return;
    try {
      const parsed = JSON.parse(fs.readFileSync(this.filePath, 'utf8')) as Partial<PolicyConfig>;
      this.config = {
        ...createDefaultPolicy(),
        ...parsed,
        protectedPaths: Array.isArray(parsed.protectedPaths)
          ? parsed.protectedPaths
          : [...DEFAULT_PROTECTED_PATHS],
        rules: Array.isArray(parsed.rules) ? parsed.rules : [],
        httpUpstreams:
          parsed.httpUpstreams && typeof parsed.httpUpstreams === 'object'
            ? parsed.httpUpstreams
            : {},
      };
    } catch {
      // fall back to default policy if unreadable
    }
  }

  save(): void {
    if (!this.filePath) return;
    writeFileAtomic(this.filePath, JSON.stringify(this.config, null, 2));
  }

  get(): PolicyConfig {
    return structuredClone(this.config);
  }

  update(patch: Partial<PolicyConfig>): PolicyConfig {
    this.config = {
      ...this.config,
      ...patch,
      protectedPaths: patch.protectedPaths ? [...patch.protectedPaths] : this.config.protectedPaths,
      rules: patch.rules ? patch.rules.map((r) => ({ ...r })) : this.config.rules,
      httpUpstreams: patch.httpUpstreams ? { ...patch.httpUpstreams } : this.config.httpUpstreams,
    };
    this.save();
    return this.get();
  }

  addRule(server: string, tool: string, action: RuleAction, note?: string): ToolRule {
    // Replace existing exact match rule for same server+tool
    this.config.rules = this.config.rules.filter(
      (r) => !(r.server === server && r.tool === tool)
    );
    const rule: ToolRule = {
      id: crypto.randomUUID(),
      server,
      tool,
      action,
      note,
    };
    this.config.rules.unshift(rule);
    this.save();
    return rule;
  }

  evaluate(
    serverName: string,
    toolName: string,
    findings: ThreatFinding[],
    isQuarantined = false
  ): PolicyVerdict {
    if (isQuarantined) {
      return {
        action: 'block',
        reason: `Tool "${toolName}" on "${serverName}" is quarantined due to rug-pull or tool poisoning.`,
        ruleMatched: 'quarantine-guard',
      };
    }

    const matchingRules = this.config.rules.filter(
      (r) => matchesPattern(serverName, r.server) && matchesPattern(toolName, r.tool)
    );

    const hasCritical = findings.some((f) => f.severity === 'critical');
    const hasHigh = findings.some((f) => f.severity === 'high');

    // Explicit block always wins
    const blockRule = matchingRules.find((r) => r.action === 'block');
    if (blockRule) {
      return {
        action: 'block',
        reason: blockRule.note || `Blocked by explicit rule (${blockRule.server}/${blockRule.tool}).`,
        ruleMatched: `rule:${blockRule.id}`,
      };
    }

    // Monitor mode logs everything without interrupting
    if (this.config.mode === 'monitor') {
      return {
        action: 'allow',
        reason: 'Monitor mode — logged without pausing.',
        ruleMatched: 'mode:monitor',
      };
    }

    // Optional hard auto-block on critical findings
    if (hasCritical && this.config.blockOnCritical) {
      return {
        action: 'block',
        reason: 'Auto-blocked critical threat finding (blockOnCritical enabled).',
        ruleMatched: 'critical-auto-block',
      };
    }

    // Explicit ask rule
    const askRule = matchingRules.find((r) => r.action === 'ask');
    if (askRule) {
      return {
        action: 'ask',
        reason: askRule.note || `Paused by approval rule (${askRule.server}/${askRule.tool}).`,
        ruleMatched: `rule:${askRule.id}`,
      };
    }

    // Explicit allow rule (still pause on critical threat unless explicitly disabled)
    const allowRule = matchingRules.find((r) => r.action === 'allow');
    if (allowRule) {
      if (hasCritical) {
        return {
          action: 'ask',
          reason: 'Critical threat detected — overriding allow rule for human review.',
          ruleMatched: 'critical-override',
        };
      }
      return {
        action: 'allow',
        reason: allowRule.note || `Allowed by rule (${allowRule.server}/${allowRule.tool}).`,
        ruleMatched: `rule:${allowRule.id}`,
      };
    }

    // Strict mode pauses every un-allowlisted tool call
    if (this.config.mode === 'strict') {
      return {
        action: 'ask',
        reason: 'Strict zero-trust mode requires approval for un-allowlisted calls.',
        ruleMatched: 'mode:strict',
      };
    }

    // Balanced mode defaults
    if (hasCritical || hasHigh) {
      return {
        action: 'ask',
        reason: findings[0]?.title || 'High-severity finding requires human review.',
        ruleMatched: 'threat-detection',
      };
    }

    if (DESTRUCTIVE_TOOL_VERBS.test(toolName)) {
      return {
        action: 'ask',
        reason: `Potentially destructive or outbound tool "${toolName}" requires approval.`,
        ruleMatched: 'destructive-verb',
      };
    }

    return {
      action: 'allow',
      reason: 'Clean read-only tool call allowed in balanced mode.',
      ruleMatched: 'mode:balanced',
    };
  }
}
