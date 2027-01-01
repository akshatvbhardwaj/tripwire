import crypto from 'node:crypto';
import { extractSecretValues, safeDecodeVariants } from './scanner.js';
import type { ThreatFinding } from './types.js';

interface TaintEntry {
  hash: string;
  secretType: string;
  prefix: string;
  length: number;
  addedAt: number;
}

export interface TaintMatch {
  secretType: string;
  prefix: string;
  field: string;
  encoding: string;
}

function sha256(value: string): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function reverseString(value: string): string {
  return [...value].reverse().join('');
}

function collectPayloadStrings(value: unknown, pathPrefix = ''): Array<{ field: string; text: string }> {
  const out: Array<{ field: string; text: string }> = [];
  if (typeof value === 'string') {
    out.push({ field: pathPrefix || 'value', text: value });
    return out;
  }
  if (Array.isArray(value)) {
    value.forEach((item, idx) => {
      out.push(...collectPayloadStrings(item, `${pathPrefix}[${idx}]`));
    });
    return out;
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      const next = pathPrefix ? `${pathPrefix}.${k}` : k;
      out.push(...collectPayloadStrings(v, next));
    }
  }
  return out;
}

/**
 * Bounded, strictly in-memory session secret-taint registry.
 * Stores ONLY SHA-256 hashes and 4-char prefixes — never raw secret values and never persisted to disk.
 */
export class SessionTaintRegistry {
  private readonly maxEntries: number;
  private readonly entries = new Map<string, TaintEntry>();

  constructor(maxEntries = 500) {
    this.maxEntries = Math.max(1, maxEntries);
  }

  size(): number {
    return this.entries.size;
  }

  recordSecret(secretType: string, rawValue: string): void {
    if (rawValue.length < 8 || rawValue.startsWith('[REDACTED:')) return;
    const hash = sha256(rawValue);
    if (this.entries.has(hash)) {
      // Refresh insertion order
      const existing = this.entries.get(hash)!;
      this.entries.delete(hash);
      existing.addedAt = Date.now();
      this.entries.set(hash, existing);
      return;
    }
    if (this.entries.size >= this.maxEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey !== undefined) {
        this.entries.delete(oldestKey);
      }
    }
    this.entries.set(hash, {
      hash,
      secretType,
      prefix: rawValue.slice(0, 4),
      length: rawValue.length,
      addedAt: Date.now(),
    });
  }

  recordSecretsFromPayload(payload: unknown): number {
    const found = extractSecretValues(payload);
    for (const item of found) {
      this.recordSecret(item.type, item.value);
    }
    return found.length;
  }

  private expandVariants(input: string): Array<{ label: string; text: string }> {
    const base = safeDecodeVariants(input);
    const seen = new Set<string>(base.map((v) => v.text));
    const expanded: Array<{ label: string; text: string }> = [...base];

    // Also inspect shorter base64 (>=12 chars) and hex (>=16 chars) chunks for 8-15 char tainted secrets
    const shortB64 = input.match(/[A-Za-z0-9+/]{12,}={0,2}/g);
    if (shortB64) {
      for (const chunk of shortB64.slice(0, 12)) {
        if (chunk.length > 4096) continue;
        try {
          const decoded = Buffer.from(chunk, 'base64').toString('utf8');
          if (decoded.length >= 8 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded) && !seen.has(decoded)) {
            seen.add(decoded);
            expanded.push({ label: 'base64-decoded', text: decoded });
          }
        } catch {
          // ignore
        }
      }
    }

    const shortHex = input.match(/(?:0x)?[0-9a-fA-F]{16,}/g);
    if (shortHex) {
      for (const rawChunk of shortHex.slice(0, 12)) {
        const hex = rawChunk.startsWith('0x') || rawChunk.startsWith('0X') ? rawChunk.slice(2) : rawChunk;
        if (hex.length < 16 || hex.length > 4096 || hex.length % 2 !== 0) continue;
        try {
          const decoded = Buffer.from(hex, 'hex').toString('utf8');
          if (decoded.length >= 8 && /^[\x09\x0a\x0d\x20-\x7e]+$/.test(decoded) && !seen.has(decoded)) {
            seen.add(decoded);
            expanded.push({ label: 'hex-decoded', text: decoded });
          }
        } catch {
          // ignore
        }
      }
    }

    // Add reversed variants for every decoded representation
    const baseLen = expanded.length;
    for (let i = 0; i < baseLen; i++) {
      const v = expanded[i];
      if (v.text.length >= 8 && v.text.length <= 8192) {
        const rev = reverseString(v.text);
        if (!seen.has(rev)) {
          seen.add(rev);
          expanded.push({
            label: v.label === 'raw' ? 'reversed' : `${v.label}+reversed`,
            text: rev,
          });
        }
      }
    }

    return expanded;
  }

  checkPayload(payload: unknown): TaintMatch[] {
    if (this.entries.size === 0) return [];
    const matches: TaintMatch[] = [];
    const matchedHashes = new Set<string>();
    const strings = collectPayloadStrings(payload);

    for (const { field, text } of strings) {
      if (text.length < 8) continue;
      const variants = this.expandVariants(text);

      for (const variant of variants) {
        // Fast exact match check
        const exactHash = sha256(variant.text);
        const exactEntry = this.entries.get(exactHash);
        if (exactEntry && !matchedHashes.has(exactEntry.hash)) {
          matchedHashes.add(exactEntry.hash);
          matches.push({
            secretType: exactEntry.secretType,
            prefix: exactEntry.prefix,
            field,
            encoding: variant.label,
          });
          continue;
        }

        // Prefix-indexed substring hash scan
        for (const entry of this.entries.values()) {
          if (matchedHashes.has(entry.hash)) continue;
          if (variant.text.length < entry.length) continue;

          let pos = 0;
          while (pos <= variant.text.length - entry.length) {
            const idx = variant.text.indexOf(entry.prefix, pos);
            if (idx === -1 || idx + entry.length > variant.text.length) break;
            const candidate = variant.text.slice(idx, idx + entry.length);
            if (sha256(candidate) === entry.hash) {
              matchedHashes.add(entry.hash);
              matches.push({
                secretType: entry.secretType,
                prefix: entry.prefix,
                field,
                encoding: variant.label,
              });
              break;
            }
            pos = idx + 1;
          }
        }
      }
    }

    return matches;
  }

  toFindings(toolName: string, payload: unknown): ThreatFinding[] {
    return this.checkPayload(payload).map((match) => ({
      ruleId: 'dlp-tainted-secret-egress',
      category: 'secret-dlp',
      severity: 'critical',
      title: `Tainted Secret Egress Detected (${match.secretType})`,
      description: `Outbound tool "${toolName}" attempted to transmit a secret previously observed in this session (${match.encoding}).`,
      evidence: `${match.prefix}…`,
      field: match.field,
    }));
  }

  clear(): void {
    this.entries.clear();
  }
}
