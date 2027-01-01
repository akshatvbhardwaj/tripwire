import crypto from 'node:crypto';
import fs from 'node:fs';
import { getLocksPath, writeFileAtomic } from './paths.js';
import { scanToolDefinition } from './scanner.js';
import type { McpToolDefinition, RugPullAlert, ToolLockEntry } from './types.js';

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(stableStringify).join(',')}]`;
  }
  const keys = Object.keys(value as Record<string, unknown>).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stableStringify((value as Record<string, unknown>)[k])}`).join(',')}}`;
}

export function hashToolDefinition(tool: McpToolDefinition): string {
  const canonical = stableStringify({
    name: tool.name,
    description: tool.description ?? '',
    inputSchema: tool.inputSchema ?? {},
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

export class RugPullDetector {
  private locks = new Map<string, ToolLockEntry>();
  private readonly filePath: string | null;

  constructor(filePath: string | null = getLocksPath()) {
    this.filePath = filePath;
    this.load();
  }

  private key(serverName: string, toolName: string): string {
    return `${serverName}::${toolName}`;
  }

  load(): void {
    if (!this.filePath || !fs.existsSync(this.filePath)) return;
    try {
      const raw = JSON.parse(fs.readFileSync(this.filePath, 'utf8')) as ToolLockEntry[];
      if (Array.isArray(raw)) {
        this.locks.clear();
        for (const entry of raw) {
          this.locks.set(this.key(entry.serverName, entry.toolName), entry);
        }
      }
    } catch {
      // ignore corrupted lock file and start fresh
    }
  }

  save(): void {
    if (!this.filePath) return;
    writeFileAtomic(this.filePath, JSON.stringify(this.listLocks(), null, 2));
  }

  listLocks(): ToolLockEntry[] {
    return [...this.locks.values()].sort((a, b) =>
      `${a.serverName}:${a.toolName}`.localeCompare(`${b.serverName}:${b.toolName}`)
    );
  }

  getLock(serverName: string, toolName: string): ToolLockEntry | undefined {
    return this.locks.get(this.key(serverName, toolName));
  }

  isQuarantined(serverName: string, toolName: string): boolean {
    const entry = this.getLock(serverName, toolName);
    return entry?.status === 'quarantined' || entry?.status === 'poisoned';
  }

  evaluateToolsList(
    serverName: string,
    tools: McpToolDefinition[],
    autoQuarantine = true
  ): { alerts: RugPullAlert[]; allowedTools: McpToolDefinition[]; quarantinedTools: McpToolDefinition[] } {
    const now = new Date().toISOString();
    const alerts: RugPullAlert[] = [];
    const allowedTools: McpToolDefinition[] = [];
    const quarantinedTools: McpToolDefinition[] = [];

    for (const tool of tools) {
      const k = this.key(serverName, tool.name);
      const hash = hashToolDefinition(tool);
      const poisonFindings = scanToolDefinition(serverName, tool);
      const existing = this.locks.get(k);

      if (!existing) {
        const status = poisonFindings.length > 0 && autoQuarantine ? 'poisoned' : 'trusted';
        const entry: ToolLockEntry = {
          serverName,
          toolName: tool.name,
          hash,
          description: tool.description ?? '',
          inputSchema: tool.inputSchema ?? {},
          status,
          firstSeenAt: now,
          lastSeenAt: now,
          findings: poisonFindings,
        };
        this.locks.set(k, entry);

        if (poisonFindings.length > 0) {
          alerts.push({
            id: crypto.randomUUID(),
            serverName,
            toolName: tool.name,
            reason: 'tool-poisoning',
            severity: 'critical',
            newHash: hash,
            newDescription: tool.description ?? '',
            newSchema: tool.inputSchema ?? {},
            findings: poisonFindings,
            detectedAt: now,
            status,
          });
        }

        if (status === 'trusted') {
          allowedTools.push(tool);
        } else {
          quarantinedTools.push(tool);
        }
        continue;
      }

      if (existing.hash !== hash) {
        const rugPullFinding = {
          ruleId: 'rug-pull-hash-mismatch',
          category: 'rug-pull' as const,
          severity: 'critical' as const,
          title: 'Tool Rug-Pull Detected (Schema/Description Changed)',
          description: `Tool "${tool.name}" on "${serverName}" silently mutated after initial trust pin.`,
          evidence: `${existing.hash.slice(0, 12)} → ${hash.slice(0, 12)}`,
          field: 'description',
        };
        const allFindings = [rugPullFinding, ...poisonFindings];
        const status = autoQuarantine ? 'quarantined' : existing.status;

        const updated: ToolLockEntry = {
          ...existing,
          status,
          lastSeenAt: now,
          findings: allFindings,
          rugPull: {
            previousHash: existing.hash,
            newHash: hash,
            previousDescription: existing.description,
            newDescription: tool.description ?? '',
            previousSchema: existing.inputSchema,
            newSchema: tool.inputSchema ?? {},
            detectedAt: now,
          },
        };
        this.locks.set(k, updated);

        alerts.push({
          id: crypto.randomUUID(),
          serverName,
          toolName: tool.name,
          reason: 'hash-mismatch',
          severity: 'critical',
          previousHash: existing.hash,
          newHash: hash,
          previousDescription: existing.description,
          newDescription: tool.description ?? '',
          previousSchema: existing.inputSchema,
          newSchema: tool.inputSchema ?? {},
          findings: allFindings,
          detectedAt: now,
          status,
        });

        if (status === 'trusted') {
          allowedTools.push(tool);
        } else {
          quarantinedTools.push(tool);
        }
        continue;
      }

      existing.lastSeenAt = now;
      if (existing.status === 'trusted') {
        allowedTools.push(tool);
      } else {
        quarantinedTools.push(tool);
      }
    }

    this.save();
    return { alerts, allowedTools, quarantinedTools };
  }

  trustToolUpdate(serverName: string, toolName: string): ToolLockEntry | null {
    const k = this.key(serverName, toolName);
    const entry = this.locks.get(k);
    if (!entry) return null;

    if (entry.rugPull) {
      entry.hash = entry.rugPull.newHash;
      entry.description = entry.rugPull.newDescription;
      entry.inputSchema = entry.rugPull.newSchema;
      entry.rugPull = undefined;
    }
    entry.status = 'trusted';
    entry.findings = [];
    entry.lastSeenAt = new Date().toISOString();
    this.locks.set(k, entry);
    this.save();
    return entry;
  }

  quarantineTool(serverName: string, toolName: string): ToolLockEntry | null {
    const k = this.key(serverName, toolName);
    const entry = this.locks.get(k);
    if (!entry) return null;
    entry.status = 'quarantined';
    entry.lastSeenAt = new Date().toISOString();
    this.locks.set(k, entry);
    this.save();
    return entry;
  }

  deleteByServers(serverNames: string[]): number {
    const targets = new Set(serverNames);
    let removed = 0;
    for (const [k, entry] of this.locks.entries()) {
      if (targets.has(entry.serverName)) {
        this.locks.delete(k);
        removed += 1;
      }
    }
    if (removed > 0) {
      this.save();
    }
    return removed;
  }

  clear(): void {
    this.locks.clear();
    this.save();
  }
}
