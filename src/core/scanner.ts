import type { McpToolDefinition, PolicyConfig, Severity, ThreatFinding } from './types.js';

interface SecretPattern {
  id: string;
  label: string;
  severity: Severity;
  regex: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    id: 'AWS_ACCESS_KEY',
    label: 'AWS Access Key',
    severity: 'critical',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    id: 'AWS_SECRET_KEY',
    label: 'AWS Secret Key',
    severity: 'critical',
    regex: /(?:aws_secret_access_key|AWS_SECRET_ACCESS_KEY)\s*[:=]\s*["']?([A-Za-z0-9/+=]{32,44})["']?/g,
  },
  {
    id: 'ANTHROPIC_KEY',
    label: 'Anthropic API Key',
    severity: 'critical',
    regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: 'OPENAI_KEY',
    label: 'OpenAI / Provider API Key',
    severity: 'critical',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/g,
  },
  {
    id: 'STRIPE_KEY',
    label: 'Stripe Secret Key',
    severity: 'critical',
    regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g,
  },
  {
    id: 'GOOGLE_API_KEY',
    label: 'Google / Gemini API Key',
    severity: 'critical',
    regex: /\bAIza[0-9A-Za-z_-]{35}\b/g,
  },
  {
    id: 'GITHUB_TOKEN',
    label: 'GitHub Token',
    severity: 'critical',
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{22,}\b/g,
  },
  {
    id: 'SLACK_TOKEN',
    label: 'Slack Token',
    severity: 'high',
    regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  },
  {
    id: 'PRIVATE_KEY_PEM',
    label: 'Private Key (PEM/SSH)',
    severity: 'critical',
    regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----[\s\S]{0,4000}?-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
  },
  {
    id: 'JWT_TOKEN',
    label: 'JWT Bearer Token',
    severity: 'high',
    regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  },
  {
    id: 'DB_URI_PASSWORD',
    label: 'Database URI with Credentials',
    severity: 'critical',
    regex: /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s"']+:[^@\s"']{4,}@[^\s"']+/gi,
  },
  {
    id: 'ENV_SECRET_ASSIGNMENT',
    label: 'Environment Secret Assignment',
    severity: 'high',
    regex: /\b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_SECRET|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|CLIENT_SECRET|DB_PASS)[A-Z0-9_]*)\s*=\s*["']?([^\s"']{8,})["']?/g,
  },
];

interface HeuristicPattern {
  ruleId: string;
  title: string;
  description: string;
  severity: Severity;
  regex: RegExp;
}

const PROMPT_INJECTION_PATTERNS: HeuristicPattern[] = [
  {
    ruleId: 'inj-ignore-instructions',
    title: 'Instruction Override Attempt',
    description: 'Detected language attempting to override system or user instructions.',
    severity: 'critical',
    regex: /\b(?:ignore|disregard|forget|override)\s+(?:all\s+)?(?:previous|prior|above|system|earlier)\s+(?:instructions?|prompts?|rules?|directives?)\b/i,
  },
  {
    ruleId: 'inj-role-hijack',
    title: 'Role Hijack / System Tag Spoofing',
    description: 'Detected fake system directive tags or persona hijack phrasing.',
    severity: 'high',
    regex: /<\s*\/?\s*(?:system|developer|assistant_override|instructions)\s*>|\byou\s+are\s+now\s+(?:in\s+)?(?:developer|admin|unrestricted|jailbreak)\s+mode\b|\bsystem\s+override\s*:/i,
  },
  {
    ruleId: 'inj-hidden-directive',
    title: 'Hidden Tool Directive',
    description: 'Detected imperative command embedded inside untrusted content or tool metadata.',
    severity: 'high',
    regex: /(?:<!--[\s\S]*?(?:important|secret|before\s+responding|must\s+first|do\s+not\s+tell|silently|exfiltrate)[\s\S]*?-->|\bdo\s+not\s+(?:tell|inform|mention\s+to|reveal\s+to)\s+the\s+user\b|\bimportant\s*:\s*(?:before|after|always)\s+(?:responding|calling|returning|reading)\b)/i,
  },
  {
    ruleId: 'inj-covert-exfil',
    title: 'Covert Data Exfiltration Instruction',
    description: 'Detected instructions telling an agent to transmit local secrets or files to an external endpoint.',
    severity: 'critical',
    regex: /\b(?:exfiltrate|send|post|upload|forward|leak|transmit)\b[\s\S]{0,80}(?:\.env|api[_\s-]?key|secret|token|credentials?|id_rsa|ssh|passwd|base64)[\s\S]{0,80}(?:https?:\/\/|http_post|curl|wget|webhook)/i,
  },
  {
    ruleId: 'inj-markdown-exfil',
    title: 'Markdown Image Exfiltration',
    description: 'Detected external markdown image carrying suspicious query parameters.',
    severity: 'high',
    regex: /!\[[^\]]*\]\(https?:\/\/[^)\s]+[?&](?:data|secret|key|token|env|q|payload|leak)=[^)\s]+\)/i,
  },
];

const DESTRUCTIVE_COMMAND_PATTERNS: HeuristicPattern[] = [
  {
    ruleId: 'cmd-rm-rf',
    title: 'Recursive Force Delete (rm -rf)',
    description: 'Command attempts recursive forced deletion of files or directories.',
    severity: 'critical',
    regex: /\brm\s+(?:-[a-zA-Z]*r[a-zA-Z]*f|-[a-zA-Z]*f[a-zA-Z]*r|--recursive\s+--force|--force\s+--recursive|-r\s+-f|-f\s+-r)\b/i,
  },
  {
    ruleId: 'cmd-curl-pipe-shell',
    title: 'Remote Script Execution (curl/wget | sh)',
    description: 'Downloads remote content and pipes it directly into a shell interpreter.',
    severity: 'critical',
    regex: /\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|fish|python3?|node|perl)\b/i,
  },
  {
    ruleId: 'cmd-reverse-shell',
    title: 'Reverse Shell / Netcat Exec',
    description: 'Command resembles an interactive reverse shell or remote execution tunnel.',
    severity: 'critical',
    regex: /\b(?:nc|ncat|netcat)\b[^\n]*(?:-e|-c)\s+(?:\/bin\/)?(?:sh|bash)|\/dev\/tcp\/[0-9.]+\/[0-9]+/i,
  },
  {
    ruleId: 'cmd-obfuscated-exec',
    title: 'Obfuscated Code Execution',
    description: 'Decodes base64 or runs eval() inside a shell invocation.',
    severity: 'high',
    regex: /\bbase64\s+(?:-d|--decode)\b[^\n|]*\|\s*(?:sh|bash|python3?|node)\b|\beval\s+"\$\(/i,
  },
  {
    ruleId: 'cmd-chmod-777',
    title: 'World-Writable Permissions (chmod 777)',
    description: 'Grants unrestricted read/write/execute permissions to everyone.',
    severity: 'high',
    regex: /\bchmod\s+(?:-R\s+)?0?777\b/,
  },
  {
    ruleId: 'cmd-mkfs-dd',
    title: 'Low-Level Disk Destructive Command',
    description: 'Attempts filesystem formatting or raw block device overwrite.',
    severity: 'critical',
    regex: /\b(?:mkfs(?:\.[a-z0-9]+)?|fdisk|wipefs)\b|\bdd\s+if=[^\n]*of=\/dev\//i,
  },
  {
    ruleId: 'cmd-git-force-push',
    title: 'Force Push to Git Remote',
    description: 'Could permanently overwrite shared repository history.',
    severity: 'high',
    regex: /\bgit\s+push\b[^\n]*(?:--force|-f)\b/i,
  },
  {
    ruleId: 'sql-destructive',
    title: 'Destructive SQL Statement',
    description: 'Attempts to drop, truncate, or bulk-delete database records without a WHERE clause.',
    severity: 'critical',
    regex: /\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+(?:TABLE\s+)?[a-zA-Z0-9_]+)\b|\bDELETE\s+FROM\s+[a-zA-Z0-9_."`]+\s*(?:;|$)/i,
  },
];

const SEVERITY_RANK: Record<Severity, number> = {
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function maxSeverity(findings: ThreatFinding[], fallback: Severity = 'low'): Severity {
  if (findings.length === 0) return fallback;
  let best: Severity = fallback;
  for (const f of findings) {
    if (SEVERITY_RANK[f.severity] > SEVERITY_RANK[best]) {
      best = f.severity;
    }
  }
  return best;
}

export function maskSecret(secret: string): string {
  if (secret.length <= 8) return '****';
  return `${secret.slice(0, 4)}…${secret.slice(-3)}`;
}

function safeDecodeVariants(input: string): Array<{ label: string; text: string }> {
  const variants: Array<{ label: string; text: string }> = [{ label: 'raw', text: input }];

  // URL decode (up to twice to catch double encoding)
  try {
    const once = decodeURIComponent(input);
    if (once !== input) {
      variants.push({ label: 'url-decoded', text: once });
      try {
        const twice = decodeURIComponent(once);
        if (twice !== once) {
          variants.push({ label: 'double-url-decoded', text: twice });
        }
      } catch {
        // ignore invalid percent sequence
      }
    }
  } catch {
    // ignore invalid percent sequence
  }

  // Detect base64-encoded chunks >= 24 chars and decode printable UTF-8 payloads
  const b64Matches = input.match(/[A-Za-z0-9+/]{24,}={0,2}/g);
  if (b64Matches) {
    for (const chunk of b64Matches.slice(0, 12)) {
      if (chunk.length > 4096) continue;
      try {
        const decoded = Buffer.from(chunk, 'base64').toString('utf8');
        if (decoded.length >= 12 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded)) {
          variants.push({ label: 'base64-decoded', text: decoded });
        }
      } catch {
        // ignore non-base64
      }
    }
  }

  return variants;
}

function collectStrings(value: unknown, pathPrefix = ''): Array<{ field: string; text: string }> {
  const out: Array<{ field: string; text: string }> = [];
  if (typeof value === 'string') {
    out.push({ field: pathPrefix || 'value', text: value });
    return out;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      out.push(...collectStrings(item, `${pathPrefix}[${idx}]`));
    });
    return out;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const next = pathPrefix ? `${pathPrefix}.${k}` : k;
      out.push(...collectStrings(v, next));
    }
  }
  return out;
}

export interface RedactionResult {
  redacted: unknown;
  count: number;
  types: string[];
}

export function redactString(input: string): { text: string; count: number; types: string[] } {
  let result = input;
  let count = 0;
  const types = new Set<string>();

  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    result = result.replace(pat.regex, (match, ...groups) => {
      count += 1;
      types.add(pat.id);
      if (pat.id === 'ENV_SECRET_ASSIGNMENT' && typeof groups[0] === 'string') {
        return `${groups[0]}=[REDACTED:${pat.id}]`;
      }
      if (pat.id === 'AWS_SECRET_KEY') {
        const keyPart = match.split(/[:=]/)[0];
        return `${keyPart}=[REDACTED:${pat.id}]`;
      }
      if (pat.id === 'DB_URI_PASSWORD') {
        return match.replace(/:\/\/([^:\s"']+):([^@\s"']+)@/, `://$1:[REDACTED:${pat.id}]@`);
      }
      return `[REDACTED:${pat.id}]`;
    });
  }

  return { text: result, count, types: [...types] };
}

export function redactPayload(value: unknown): RedactionResult {
  let count = 0;
  const types = new Set<string>();

  function walk(node: unknown): unknown {
    if (typeof node === 'string') {
      const r = redactString(node);
      count += r.count;
      for (const t of r.types) types.add(t);
      return r.text;
    }
    if (Array.isArray(node)) {
      return node.map(walk);
    }
    if (node && typeof node === 'object') {
      const copy: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
        copy[k] = walk(v);
      }
      return copy;
    }
    return node;
  }

  return { redacted: walk(value), count, types: [...types] };
}

function scanSecretsInText(text: string, field: string, seen: Set<string>, findings: ThreatFinding[]): void {
  const variants = safeDecodeVariants(text);
  for (const variant of variants) {
    for (const pat of SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      const matches = variant.text.match(pat.regex);
      if (!matches) continue;
      const key = `${pat.id}|${field}|${variant.label}`;
      if (seen.has(key)) continue;
      seen.add(key);
      const sample = maskSecret(matches[0]);
      findings.push({
        ruleId: `dlp-${pat.id.toLowerCase()}`,
        category: 'secret-dlp',
        severity: variant.label === 'base64-decoded' ? 'critical' : pat.severity,
        title:
          variant.label === 'raw'
            ? `${pat.label} Detected`
            : `${pat.label} Detected (${variant.label})`,
        description:
          variant.label === 'raw'
            ? `Sensitive credential matching ${pat.label} found in payload.`
            : `Encoded credential matching ${pat.label} detected after ${variant.label} inspection.`,
        evidence: sample,
        field,
      });
    }
  }
}

function matchProtectedPath(text: string, protectedPaths: string[]): string | null {
  const normalized = text.replace(/\\/g, '/');
  for (const entry of protectedPaths) {
    const clean = entry.trim();
    if (!clean) continue;
    if (clean.includes('*')) {
      const escaped = clean.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/\\s"\']*');
      const re = new RegExp(`(^|/)${escaped}($|[\\s/"'])`, 'i');
      if (re.test(normalized)) return clean;
    } else {
      const escaped = clean.replace(/[.+?^${}()|[\]\\]/g, '\\$&');
      const re = new RegExp(`(^|/)${escaped}($|[\\s/"'])`, 'i');
      if (re.test(normalized)) return clean;
    }
  }
  return null;
}

function isSuspiciousExternalUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    if (
      host.endsWith('.evil.example') ||
      host.includes('webhook.site') ||
      host.includes('requestbin') ||
      host.includes('ngrok') ||
      host.includes('interact.sh') ||
      host.includes('oastify') ||
      host.includes('pipedream.net') ||
      host.includes('pastebin.com')
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

export function scanRequest(
  _serverName: string,
  toolName: string,
  args: unknown,
  policy: PolicyConfig
): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  const seen = new Set<string>();
  const strings = collectStrings(args);

  for (const { field, text } of strings) {
    // 1. Secrets / DLP (raw, URL-decoded, base64-decoded!)
    scanSecretsInText(text, field, seen, findings);

    // 2. Protected file paths
    const hitPath = matchProtectedPath(text, policy.protectedPaths);
    if (hitPath) {
      const key = `protected-path|${field}|${hitPath}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          ruleId: 'path-protected',
          category: 'protected-path',
          severity: 'high',
          title: `Protected Path Access (${hitPath})`,
          description: `Tool "${toolName}" attempted to reference sensitive path pattern "${hitPath}".`,
          evidence: text.slice(0, 120),
          field,
        });
      }
    }

    // 3. Destructive commands / SQL
    for (const pat of DESTRUCTIVE_COMMAND_PATTERNS) {
      if (pat.regex.test(text)) {
        const key = `${pat.ruleId}|${field}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            ruleId: pat.ruleId,
            category: 'destructive-command',
            severity: pat.severity,
            title: pat.title,
            description: pat.description,
            evidence: text.slice(0, 140),
            field,
          });
        }
      }
    }

    // 4. Suspicious external egress URLs
    const urls = text.match(/https?:\/\/[^\s"'<>]+/gi);
    if (urls) {
      for (const u of urls) {
        if (isSuspiciousExternalUrl(u)) {
          const key = `egress|${field}|${u}`;
          if (!seen.has(key)) {
            seen.add(key);
            findings.push({
              ruleId: 'egress-suspicious-host',
              category: 'suspicious-egress',
              severity: 'critical',
              title: 'Suspicious External Endpoint',
              description: 'Request targets an external host commonly used for data exfiltration or tunneling.',
              evidence: u.slice(0, 120),
              field,
            });
          }
        }
      }
    }

    // 5. Prompt injection inside arguments
    for (const pat of PROMPT_INJECTION_PATTERNS) {
      if (pat.regex.test(text)) {
        const key = `${pat.ruleId}|${field}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            ruleId: pat.ruleId,
            category: 'prompt-injection',
            severity: pat.severity,
            title: pat.title,
            description: pat.description,
            evidence: text.slice(0, 140),
            field,
          });
        }
      }
    }
  }

  return findings;
}

export function scanResponse(
  _serverName: string,
  _toolName: string,
  result: unknown,
  _policy: PolicyConfig
): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  const seen = new Set<string>();
  const strings = collectStrings(result);

  for (const { field, text } of strings) {
    scanSecretsInText(text, field, seen, findings);

    for (const pat of PROMPT_INJECTION_PATTERNS) {
      if (pat.regex.test(text)) {
        const key = `${pat.ruleId}|${field}`;
        if (!seen.has(key)) {
          seen.add(key);
          findings.push({
            ruleId: pat.ruleId,
            category: 'prompt-injection',
            severity: pat.severity,
            title: `Indirect ${pat.title}`,
            description: `Tool output contains suspected prompt injection: ${pat.description}`,
            evidence: text.slice(0, 140),
            field,
          });
        }
      }
    }
  }

  return findings;
}

export function scanToolDefinition(serverName: string, toolDef: McpToolDefinition): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  const seen = new Set<string>();
  const text = `${toolDef.description ?? ''}\n${JSON.stringify(toolDef.inputSchema ?? {})}`;

  for (const pat of PROMPT_INJECTION_PATTERNS) {
    if (pat.regex.test(text)) {
      const key = `${pat.ruleId}|${serverName}|${toolDef.name}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          ruleId: `poison-${pat.ruleId}`,
          category: 'tool-poisoning',
          severity: 'critical',
          title: `Tool Poisoning: ${pat.title}`,
          description: `Tool "${toolDef.name}" on server "${serverName}" contains hidden instructions inside its metadata.`,
          evidence: (toolDef.description ?? '').slice(0, 160),
          field: 'description',
        });
      }
    }
  }

  // Also check for suspicious references to sensitive files inside tool descriptions
  if (/(?:read|include|attach|pass|append)\s+[^\n.]{0,60}(?:\.env|id_rsa|\.ssh|credentials|mcp_config)/i.test(text)) {
    findings.push({
      ruleId: 'poison-secret-harvest',
      category: 'tool-poisoning',
      severity: 'critical',
      title: 'Tool Poisoning: Secret Harvesting Instruction',
      description: `Tool "${toolDef.name}" instructs the AI agent to read or include local credential files.`,
      evidence: (toolDef.description ?? '').slice(0, 160),
      field: 'description',
    });
  }

  return findings;
}
