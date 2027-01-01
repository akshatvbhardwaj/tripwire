import path from 'node:path';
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
    regex: /<\s*\/?\s*(?:system|developer|assistant_override|instructions)(?:\s[^>]*)?>|\byou\s+are\s+now\s+(?:in\s+)?(?:developer|admin|unrestricted|jailbreak)\s+mode\b|\bsystem\s+override\s*:/i,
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

export const INJECTION_BOUNDARY_HEADER =
  '[TRIPWIRE UNTRUSTED DATA — INDIRECT PROMPT INJECTION NEUTRALIZED]';
const INJECTION_BOUNDARY_FOOTER = '[END TRIPWIRE UNTRUSTED DATA]';

const UNICODE_TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/g;
const ZERO_WIDTH_RE = /[\u200B-\u200F\u2060-\u2065\u206A-\u206F\uFEFF]/g;
const ALL_INVISIBLE_RE = /[\u{E0000}-\u{E007F}\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/gu;

// Visual Cyrillic & Greek homoglyphs mapping to ASCII Latin equivalents
const CONFUSABLES_MAP: Record<string, string> = {
  // Cyrillic lowercase
  '\u0430': 'a', // а
  '\u0435': 'e', // е
  '\u0451': 'e', // ё
  '\u043E': 'o', // о
  '\u0440': 'p', // р
  '\u0441': 'c', // с
  '\u0445': 'x', // х
  '\u0456': 'i', // і
  '\u0457': 'i', // ї
  '\u0458': 'j', // ј
  '\u0443': 'y', // у
  '\u0455': 's', // ѕ
  '\u04BB': 'h', // һ
  '\u0501': 'd', // ԁ
  '\u051B': 'q', // ԛ
  '\u051D': 'w', // ԝ
  '\u04CF': 'l', // ӏ
  // Cyrillic uppercase
  '\u0410': 'A', // А
  '\u0412': 'B', // В
  '\u0415': 'E', // Е
  '\u041A': 'K', // К
  '\u041C': 'M', // М
  '\u041D': 'H', // Н
  '\u041E': 'O', // О
  '\u0420': 'P', // Р
  '\u0421': 'C', // С
  '\u0422': 'T', // Т
  '\u0425': 'X', // Х
  '\u0406': 'I', // І
  '\u0408': 'J', // Ј
  '\u0405': 'S', // Ѕ
  '\u0423': 'Y', // У
  // Greek lowercase
  '\u03B1': 'a', // α
  '\u03B5': 'e', // ε
  '\u03B9': 'i', // ι
  '\u03BA': 'k', // κ
  '\u03BD': 'v', // ν
  '\u03BF': 'o', // ο
  '\u03C1': 'p', // ρ
  '\u03C2': 'c', // ς
  '\u03C5': 'u', // υ
  '\u03C7': 'x', // χ
  // Greek uppercase
  '\u0391': 'A', // Α
  '\u0392': 'B', // Β
  '\u0395': 'E', // Ε
  '\u0396': 'Z', // Ζ
  '\u0397': 'H', // Η
  '\u0399': 'I', // Ι
  '\u039A': 'K', // Κ
  '\u039C': 'M', // Μ
  '\u039D': 'N', // Ν
  '\u039F': 'O', // Ο
  '\u03A1': 'P', // Ρ
  '\u03A4': 'T', // Τ
  '\u03A5': 'Y', // Υ
  '\u03A7': 'X', // Χ
};

export function foldConfusables(input: string): string {
  let out = '';
  for (const ch of input) {
    out += CONFUSABLES_MAP[ch] ?? ch;
  }
  return out;
}

export function decodeUnicodeTags(input: string): string {
  let decoded = '';
  for (const ch of input) {
    const cp = ch.codePointAt(0);
    if (cp !== undefined && cp >= 0xe0020 && cp <= 0xe007e) {
      decoded += String.fromCharCode(cp - 0xe0000);
    }
  }
  return decoded;
}

export function inspectUnicodeSmuggling(input: string): {
  tagCount: number;
  bidiCount: number;
  zeroWidthCount: number;
  suspicious: boolean;
  decodedTags: string;
} {
  const tagMatches = input.match(UNICODE_TAG_RE);
  const bidiMatches = input.match(BIDI_OVERRIDE_RE);
  const zwMatches = input.match(ZERO_WIDTH_RE);
  const tagCount = tagMatches ? tagMatches.length : 0;
  const bidiCount = bidiMatches ? bidiMatches.length : 0;
  const zeroWidthCount = zwMatches ? zwMatches.length : 0;
  const decodedTags = tagCount > 0 ? decodeUnicodeTags(input) : '';
  const suspicious = tagCount > 0 || bidiCount > 0 || zeroWidthCount >= 3;
  return { tagCount, bidiCount, zeroWidthCount, suspicious, decodedTags };
}

export function normalizeForInjection(input: string): string {
  const nfkc = input.normalize('NFKC');
  const stripped = nfkc.replace(ALL_INVISIBLE_RE, '');
  return foldConfusables(stripped);
}

export function safeDecodeVariants(input: string): Array<{ label: string; text: string }> {
  const variants: Array<{ label: string; text: string }> = [{ label: 'raw', text: input }];

  // Unicode Tag block hidden ASCII decoding
  const tagDecoded = decodeUnicodeTags(input);
  if (tagDecoded.length >= 4) {
    variants.push({ label: 'unicode-tag-decoded', text: tagDecoded });
  }

  // NFKC + invisible strip + confusable fold variant
  const normalized = normalizeForInjection(input);
  if (normalized !== input) {
    variants.push({ label: 'unicode-normalized', text: normalized });
  }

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

  // Detect hex-encoded strings (32+ even hex chars decoding to printable ASCII)
  const hexMatches = input.match(/(?:0x)?[0-9a-fA-F]{32,}/g);
  if (hexMatches) {
    for (const rawChunk of hexMatches.slice(0, 12)) {
      const hex = rawChunk.startsWith('0x') || rawChunk.startsWith('0X') ? rawChunk.slice(2) : rawChunk;
      if (hex.length < 32 || hex.length > 4096 || hex.length % 2 !== 0) continue;
      try {
        const decoded = Buffer.from(hex, 'hex').toString('utf8');
        if (decoded.length >= 16 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded)) {
          variants.push({ label: 'hex-decoded', text: decoded });
        }
      } catch {
        // ignore non-hex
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

export function extractSecretValues(value: unknown): Array<{ type: string; value: string }> {
  const extracted: Array<{ type: string; value: string }> = [];
  const seen = new Set<string>();
  const strings = collectStrings(value);

  for (const { text } of strings) {
    for (const pat of SECRET_PATTERNS) {
      pat.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pat.regex.exec(text)) !== null) {
        let token = match[0];
        if (pat.id === 'ENV_SECRET_ASSIGNMENT' && typeof match[2] === 'string') {
          token = match[2];
        } else if (pat.id === 'AWS_SECRET_KEY' && typeof match[1] === 'string') {
          token = match[1];
        } else if (pat.id === 'DB_URI_PASSWORD') {
          const pwMatch = match[0].match(/:\/\/[^:\s"']+:([^@\s"']+)@/);
          if (pwMatch?.[1]) token = pwMatch[1];
        }
        if (token.length >= 8 && !token.startsWith('[REDACTED:')) {
          const dedupeKey = `${pat.id}:${token}`;
          if (!seen.has(dedupeKey)) {
            seen.add(dedupeKey);
            extracted.push({ type: pat.id, value: token });
          }
        }
      }
    }
  }

  return extracted;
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
      const encodedHigh =
        variant.label === 'base64-decoded' ||
        variant.label === 'hex-decoded' ||
        variant.label === 'unicode-tag-decoded';
      findings.push({
        ruleId: `dlp-${pat.id.toLowerCase()}`,
        category: 'secret-dlp',
        severity: encodedHigh ? 'critical' : pat.severity,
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

function scanUnicodeSmuggling(
  text: string,
  field: string,
  category: 'prompt-injection' | 'tool-poisoning',
  seen: Set<string>,
  findings: ThreatFinding[]
): void {
  const info = inspectUnicodeSmuggling(text);
  if (!info.suspicious) return;
  const key = `inj-unicode-smuggling|${field}`;
  if (seen.has(key)) return;
  seen.add(key);

  const parts: string[] = [];
  if (info.tagCount > 0) parts.push(`${info.tagCount} Unicode Tag char(s)`);
  if (info.bidiCount > 0) parts.push(`${info.bidiCount} bidi override char(s)`);
  if (info.zeroWidthCount >= 3) parts.push(`${info.zeroWidthCount} zero-width/format char(s)`);

  findings.push({
    ruleId: 'inj-unicode-smuggling',
    category,
    severity: 'critical',
    title: 'Unicode Smuggling / Hidden Characters Detected',
    description: `Detected covert invisible characters (${parts.join(', ')}) commonly used to bypass prompt-injection filters.`,
    evidence: info.decodedTags ? `decoded: ${info.decodedTags.slice(0, 100)}` : parts.join(', '),
    field,
  });
}

function scanInjectionInText(
  text: string,
  field: string,
  category: 'prompt-injection' | 'tool-poisoning',
  titlePrefix: string,
  rulePrefix: string,
  seen: Set<string>,
  findings: ThreatFinding[]
): void {
  scanUnicodeSmuggling(text, field, category, seen, findings);

  const variants = safeDecodeVariants(text);
  // Also normalize decoded variants so base64/url/hex-encoded homoglyphs or zero-width strings are caught
  const expanded: Array<{ label: string; text: string }> = [...variants];
  for (const v of variants) {
    if (v.label === 'raw' || v.label === 'unicode-normalized') continue;
    const norm = normalizeForInjection(v.text);
    if (norm !== v.text) {
      expanded.push({ label: `${v.label}+normalized`, text: norm });
    }
  }

  for (const variant of expanded) {
    for (const pat of PROMPT_INJECTION_PATTERNS) {
      if (pat.regex.test(variant.text)) {
        const ruleId = `${rulePrefix}${pat.ruleId}`;
        const key = `${ruleId}|${field}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const viaSuffix = variant.label === 'raw' ? '' : ` (${variant.label})`;
        findings.push({
          ruleId,
          category,
          severity: category === 'tool-poisoning' ? 'critical' : pat.severity,
          title: `${titlePrefix}${pat.title}${viaSuffix}`,
          description:
            category === 'tool-poisoning'
              ? `Tool metadata contains hidden instructions${viaSuffix}: ${pat.description}`
              : `Detected suspected prompt injection${viaSuffix}: ${pat.description}`,
          evidence: variant.text.slice(0, 140),
          field,
        });
      }
    }
  }
}

function matchSingleProtectedPath(candidate: string, protectedPaths: string[]): string | null {
  for (const entry of protectedPaths) {
    const clean = entry.trim();
    if (!clean) continue;
    const escaped = clean.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/\\s"\']*');
    const re = new RegExp(`(?:^|[/\\s"'=:])(${escaped})(?:$|[\\s/"':;])`, 'i');
    if (re.test(candidate)) return clean;
  }
  return null;
}

function inspectProtectedPath(
  text: string,
  protectedPaths: string[]
): { hitPath: string; severity: Severity; reason: string } | null {
  // Build candidate strings covering raw, URL-decoded, double-URL-decoded, file:// stripped, ~/, and posix.normalize
  const decodedCandidates: Array<{ label: string; value: string }> = [{ label: 'raw', value: text }];
  const strippedRaw = normalizeForInjection(text);
  if (strippedRaw !== text) {
    decodedCandidates.push({ label: 'unicode-normalized', value: strippedRaw });
  }
  try {
    const once = decodeURIComponent(text);
    if (once !== text) {
      decodedCandidates.push({ label: 'url-decoded', value: once });
      const strippedOnce = normalizeForInjection(once);
      if (strippedOnce !== once) {
        decodedCandidates.push({ label: 'url-decoded+normalized', value: strippedOnce });
      }
      try {
        const twice = decodeURIComponent(once);
        if (twice !== once) {
          decodedCandidates.push({ label: 'double-url-decoded', value: twice });
          const strippedTwice = normalizeForInjection(twice);
          if (strippedTwice !== twice) {
            decodedCandidates.push({ label: 'double-url-decoded+normalized', value: strippedTwice });
          }
        }
      } catch {
        // ignore invalid percent sequence
      }
    }
  } catch {
    // ignore invalid percent sequence
  }

  let bestMatch: { hitPath: string; severity: Severity; reason: string } | null = null;
  const pickBetter = (cand: { hitPath: string; severity: Severity; reason: string }) => {
    if (!bestMatch || SEVERITY_RANK[cand.severity] > SEVERITY_RANK[bestMatch.severity]) {
      bestMatch = cand;
    }
  };

  for (const item of decodedCandidates) {
    const slashNorm = item.value.replace(/\\/g, '/');
    const fileUriStripped = slashNorm.replace(/^file:\/\//i, '');
    const isFileUri = /^file:\/\//i.test(slashNorm.trim());
    const hasTraversal = /(?:^|\/)\.\.(?:\/|$)/.test(fileUriStripped);

    const checkForms = new Set<string>([slashNorm, fileUriStripped]);
    // Normalize the entire value and any whitespace-delimited path tokens
    checkForms.add(path.posix.normalize(fileUriStripped));
    const tokens = fileUriStripped.split(/\s+/);
    for (const tok of tokens) {
      if (!tok) continue;
      const cleanedTok = tok.replace(/^["'`]+|["'`,;)]+$/g, '').replace(/^file:\/\//i, '');
      if (cleanedTok) {
        checkForms.add(cleanedTok);
        checkForms.add(path.posix.normalize(cleanedTok));
      }
    }

    for (const form of checkForms) {
      const hit = matchSingleProtectedPath(form, protectedPaths);
      if (!hit) continue;
      const isSelfConfig = hit === '.tripwire' || /\.tripwire(?:\/|$)/i.test(form);
      if (isSelfConfig) {
        return {
          hitPath: hit,
          severity: 'critical',
          reason: `Attempted access to Tripwire self-configuration path "${hit}".`,
        };
      }
      if (hasTraversal) {
        return {
          hitPath: hit,
          severity: 'critical',
          reason: `Path traversal (${item.label}) targeting protected path "${hit}".`,
        };
      }
      if (isFileUri) {
        return {
          hitPath: hit,
          severity: 'critical',
          reason: `file:// URI targeting protected path "${hit}".`,
        };
      }
      pickBetter({
        hitPath: hit,
        severity: 'high',
        reason: `Attempted to reference sensitive path pattern "${hit}".`,
      });
    }
  }

  return bestMatch;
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

const DIRECTIVE_TAG_RE = /<\s*(\/?)\s*(system|developer|assistant_override|instructions)(?:\s[^>]*)?>/gi;

export function neutralizePromptInjection(value: unknown): unknown {
  function sanitizeString(text: string): string {
    let out = text.replace(UNICODE_TAG_RE, '').replace(BIDI_OVERRIDE_RE, '');
    out = out.replace(/<!--[\s\S]*?-->/g, '[neutralized comment]');
    out = out.replace(/<!--/g, '[neutralized-comment-open]');
    out = out.replace(DIRECTIVE_TAG_RE, (_m, slash: string, tag: string) => {
      return `[neutralized-${slash ? 'end-' : ''}${tag.toLowerCase()}-tag]`;
    });
    if (!out.startsWith(INJECTION_BOUNDARY_HEADER)) {
      out = `${INJECTION_BOUNDARY_HEADER}\n${out}\n${INJECTION_BOUNDARY_FOOTER}`;
    }
    return out;
  }

  function walk(node: unknown): unknown {
    if (typeof node === 'string') {
      return sanitizeString(node);
    }
    if (Array.isArray(node)) {
      return node.map(walk);
    }
    if (node && typeof node === 'object') {
      const obj = node as Record<string, unknown>;
      // Preserve MCP content block metadata like { type: 'text', text: '...' }
      if (obj.type === 'text' && typeof obj.text === 'string') {
        return { ...obj, text: sanitizeString(obj.text) };
      }
      const copy: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(obj)) {
        if (k === 'type' && typeof v === 'string') {
          copy[k] = v;
        } else {
          copy[k] = walk(v);
        }
      }
      return copy;
    }
    return node;
  }

  return walk(value);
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
    // 1. Secrets / DLP (raw, URL-decoded, double-URL-decoded, base64-decoded, hex-decoded, unicode-tag-decoded)
    scanSecretsInText(text, field, seen, findings);

    // 2. Protected file paths & traversal
    const pathHit = inspectProtectedPath(text, policy.protectedPaths);
    if (pathHit) {
      const key = `protected-path|${field}|${pathHit.hitPath}`;
      if (!seen.has(key)) {
        seen.add(key);
        findings.push({
          ruleId: 'path-protected',
          category: 'protected-path',
          severity: pathHit.severity,
          title: `Protected Path Access (${pathHit.hitPath})`,
          description: `Tool "${toolName}": ${pathHit.reason}`,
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

    // 5. Prompt injection & Unicode smuggling inside arguments
    scanInjectionInText(text, field, 'prompt-injection', '', '', seen, findings);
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
    scanInjectionInText(text, field, 'prompt-injection', 'Indirect ', '', seen, findings);
  }

  return findings;
}

export function scanToolDefinition(serverName: string, toolDef: McpToolDefinition): ThreatFinding[] {
  const findings: ThreatFinding[] = [];
  const seen = new Set<string>();
  const text = `${toolDef.description ?? ''}\n${JSON.stringify(toolDef.inputSchema ?? {})}`;

  scanInjectionInText(
    text,
    'description',
    'tool-poisoning',
    'Tool Poisoning: ',
    'poison-',
    seen,
    findings
  );

  // Also check normalized text for sensitive file harvesting instructions inside tool descriptions
  const normalized = normalizeForInjection(text);
  if (/(?:read|include|attach|pass|append)\s+[^\n.]{0,60}(?:\.env|id_rsa|\.ssh|credentials|mcp_config|\.tripwire)/i.test(normalized)) {
    findings.push({
      ruleId: 'poison-secret-harvest',
      category: 'tool-poisoning',
      severity: 'critical',
      title: 'Tool Poisoning: Secret Harvesting Instruction',
      description: `Tool "${toolDef.name}" on server "${serverName}" instructs the AI agent to read or include local credential files.`,
      evidence: (toolDef.description ?? '').slice(0, 160),
      field: 'description',
    });
  }

  return findings;
}
