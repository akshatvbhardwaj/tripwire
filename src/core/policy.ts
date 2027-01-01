import crypto from 'node:crypto';
import fs from 'node:fs';
import { getPolicyPath, writeFileAtomic } from './paths.js';
import type { FirewallMode, PolicyConfig, RuleAction, ThreatFinding, ToolRule } from './types.js';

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

const VALID_MODES = new Set<FirewallMode>(['monitor', 'balanced', 'strict']);
const VALID_ACTIONS = new Set<RuleAction>(['allow', 'ask', 'block']);

const METADATA_HOSTS = new Set([
  '169.254.169.254',
  '169.254.170.2',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'fd00:ec2::254',
  '0.0.0.0',
  '::',
  '::0',
]);

const LOOPBACK_HOSTS = new Set(['127.0.0.1', 'localhost', '::1']);

function normalizeHostname(rawHostname: string): string {
  return rawHostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

function isBlockedMetadataHost(host: string): boolean {
  if (METADATA_HOSTS.has(host)) return true;
  if (host.startsWith('169.254.')) return true;
  // IPv4-mapped IPv6 forms (e.g. ::ffff:169.254.169.254 or ::ffff:a9fe:a9fe or ::ffff:0.0.0.0)
  if (host.startsWith('::ffff:')) {
    const tail = host.slice('::ffff:'.length);
    if (tail === '0.0.0.0' || tail === '0:0' || tail.startsWith('169.254.') || tail.startsWith('a9fe:')) {
      return true;
    }
  }
  return false;
}

export function validateUpstreamUrl(raw: string): { ok: true; url: string } | { ok: false; error: string } {
  if (typeof raw !== 'string' || !raw.trim()) {
    return { ok: false, error: 'URL must be a non-empty string.' };
  }
  let parsed: URL;
  try {
    parsed = new URL(raw.trim());
  } catch {
    return { ok: false, error: `Invalid URL: "${raw}"` };
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return { ok: false, error: `Unsupported URL protocol "${parsed.protocol}" — only http: and https: are allowed.` };
  }
  const host = normalizeHostname(parsed.hostname);
  if (!host || isBlockedMetadataHost(host)) {
    return { ok: false, error: `Blocked SSRF target host "${host || raw}".` };
  }
  return { ok: true, url: parsed.toString() };
}

export function validateWebhookUrl(raw: string): { ok: true; url: string } | { ok: false; error: string } {
  const base = validateUpstreamUrl(raw);
  if (!base.ok) return base;
  const parsed = new URL(base.url);
  const host = normalizeHostname(parsed.hostname);
  if (parsed.protocol === 'http:' && !LOOPBACK_HOSTS.has(host)) {
    return {
      ok: false,
      error: 'webhookUrl must use https:// (or http:// strictly for loopback 127.0.0.1, localhost, or [::1]).',
    };
  }
  return base;
}

export function validatePolicyPatch(
  raw: unknown
): { ok: true; patch: Partial<PolicyConfig> } | { ok: false; error: string } {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'Policy update body must be a JSON object.' };
  }
  const input = raw as Record<string, unknown>;
  const patch: Partial<PolicyConfig> = {};

  if ('mode' in input && input.mode !== undefined) {
    if (typeof input.mode !== 'string' || !VALID_MODES.has(input.mode as FirewallMode)) {
      return { ok: false, error: 'Invalid "mode": must be "monitor", "balanced", or "strict".' };
    }
    patch.mode = input.mode as FirewallMode;
  }

  for (const boolKey of [
    'dlpRedaction',
    'blockOnCritical',
    'blockPromptInjection',
    'autoQuarantineRugPulls',
    'sanitizePromptInjection',
  ] as const) {
    if (boolKey in input && input[boolKey] !== undefined) {
      if (typeof input[boolKey] !== 'boolean') {
        return { ok: false, error: `Invalid "${boolKey}": must be a boolean.` };
      }
      patch[boolKey] = input[boolKey] as boolean;
    }
  }

  if ('breakpointTimeoutMs' in input && input.breakpointTimeoutMs !== undefined) {
    const val = input.breakpointTimeoutMs;
    if (typeof val !== 'number' || !Number.isFinite(val) || val < 5_000 || val > 600_000) {
      return {
        ok: false,
        error: 'Invalid "breakpointTimeoutMs": must be a number between 5000 and 600000.',
      };
    }
    patch.breakpointTimeoutMs = Math.round(val);
  }

  if ('protectedPaths' in input && input.protectedPaths !== undefined) {
    if (
      !Array.isArray(input.protectedPaths) ||
      input.protectedPaths.length > 200 ||
      input.protectedPaths.some((p) => typeof p !== 'string' || p.trim().length === 0 || p.length > 512)
    ) {
      return {
        ok: false,
        error: 'Invalid "protectedPaths": must be an array of non-empty strings (max 200).',
      };
    }
    patch.protectedPaths = input.protectedPaths.map((p) => p.trim());
  }

  if ('rules' in input && input.rules !== undefined) {
    if (!Array.isArray(input.rules) || input.rules.length > 500) {
      return { ok: false, error: 'Invalid "rules": must be an array (max 500 entries).' };
    }
    const cleanRules: ToolRule[] = [];
    for (let i = 0; i < input.rules.length; i++) {
      const r = input.rules[i];
      if (!r || typeof r !== 'object' || Array.isArray(r)) {
        return { ok: false, error: `Invalid rule at index ${i}: must be an object.` };
      }
      const ruleObj = r as Record<string, unknown>;
      if (typeof ruleObj.server !== 'string' || !ruleObj.server.trim()) {
        return { ok: false, error: `Invalid rule at index ${i}: "server" must be a non-empty string.` };
      }
      if (typeof ruleObj.tool !== 'string' || !ruleObj.tool.trim()) {
        return { ok: false, error: `Invalid rule at index ${i}: "tool" must be a non-empty string.` };
      }
      if (typeof ruleObj.action !== 'string' || !VALID_ACTIONS.has(ruleObj.action as RuleAction)) {
        return { ok: false, error: `Invalid rule at index ${i}: "action" must be "allow", "ask", or "block".` };
      }
      if (ruleObj.id !== undefined && typeof ruleObj.id !== 'string') {
        return { ok: false, error: `Invalid rule at index ${i}: "id" must be a string.` };
      }
      if (ruleObj.note !== undefined && typeof ruleObj.note !== 'string') {
        return { ok: false, error: `Invalid rule at index ${i}: "note" must be a string.` };
      }
      cleanRules.push({
        id: typeof ruleObj.id === 'string' && ruleObj.id.trim() ? ruleObj.id.trim() : crypto.randomUUID(),
        server: ruleObj.server.trim(),
        tool: ruleObj.tool.trim(),
        action: ruleObj.action as RuleAction,
        ...(typeof ruleObj.note === 'string' ? { note: ruleObj.note } : {}),
      });
    }
    patch.rules = cleanRules;
  }

  if ('httpUpstreams' in input && input.httpUpstreams !== undefined) {
    if (!input.httpUpstreams || typeof input.httpUpstreams !== 'object' || Array.isArray(input.httpUpstreams)) {
      return { ok: false, error: 'Invalid "httpUpstreams": must be an object mapping server names to URLs.' };
    }
    const cleanUpstreams: Record<string, string> = {};
    for (const [name, url] of Object.entries(input.httpUpstreams as Record<string, unknown>)) {
      if (!name.trim()) {
        return { ok: false, error: 'Invalid "httpUpstreams": server name cannot be empty.' };
      }
      if (typeof url !== 'string') {
        return { ok: false, error: `Invalid "httpUpstreams.${name}": URL must be a string.` };
      }
      const check = validateUpstreamUrl(url);
      if (!check.ok) {
        return { ok: false, error: `Invalid "httpUpstreams.${name}": ${check.error}` };
      }
      cleanUpstreams[name.trim()] = check.url;
    }
    patch.httpUpstreams = cleanUpstreams;
  }

  if ('webhookUrl' in input) {
    if (input.webhookUrl === undefined || input.webhookUrl === null || input.webhookUrl === '') {
      patch.webhookUrl = undefined;
    } else if (typeof input.webhookUrl !== 'string') {
      return { ok: false, error: 'Invalid "webhookUrl": must be a string.' };
    } else {
      const check = validateWebhookUrl(input.webhookUrl);
      if (!check.ok) {
        return { ok: false, error: `Invalid "webhookUrl": ${check.error}` };
      }
      patch.webhookUrl = check.url;
    }
  }

  return { ok: true, patch };
}

const DESTRUCTIVE_TOOL_VERBS =
  /(?:^|[_-])(delete|remove|rm|drop|truncate|destroy|exec|shell|bash|run_command|run_shell|eval|http_post|post|upload|send_email|send_message|deploy|push)(?:$|[_-])/i;

export function createDefaultPolicy(): PolicyConfig {
  return {
    mode: 'balanced',
    dlpRedaction: true,
    blockOnCritical: false,
    blockPromptInjection: true,
    autoQuarantineRugPulls: true,
    sanitizePromptInjection: true,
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
        sanitizePromptInjection:
          typeof parsed.sanitizePromptInjection === 'boolean' ? parsed.sanitizePromptInjection : true,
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
    const next: PolicyConfig = {
      ...this.config,
      ...patch,
      protectedPaths: patch.protectedPaths ? [...patch.protectedPaths] : this.config.protectedPaths,
      rules: patch.rules ? patch.rules.map((r) => ({ ...r })) : this.config.rules,
      httpUpstreams: patch.httpUpstreams ? { ...patch.httpUpstreams } : this.config.httpUpstreams,
    };
    if ('webhookUrl' in patch && !patch.webhookUrl) {
      delete next.webhookUrl;
    }
    this.config = next;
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
