import crypto from 'node:crypto';
import { DatabaseSync } from 'node:sqlite';
import { getAuditDbPath } from './paths.js';
import { redactPayload } from './scanner.js';
import type {
  AuditVerificationResult,
  Decision,
  McpEvent,
  Severity,
  ThreatFinding,
} from './types.js';

const GENESIS_HASH = '0'.repeat(64);

interface RawAuditRow {
  id: string;
  seq: number;
  timestamp: string;
  server_name: string;
  method: string;
  tool_name: string;
  direction: string;
  decision: string;
  severity: string;
  latency_ms: number;
  findings_json: string;
  request_preview: string;
  response_preview: string;
  secrets_redacted: number;
  secret_types_json: string;
  rule_matched: string | null;
  prev_hash: string;
  event_hash: string;
}

export interface AppendEventInput {
  id?: string;
  timestamp?: string;
  serverName: string;
  method: string;
  toolName: string;
  direction: 'request' | 'response' | 'system';
  decision: Decision;
  severity: Severity;
  latencyMs: number;
  findings: ThreatFinding[];
  requestPreview?: unknown;
  responsePreview?: unknown;
  secretsRedacted?: number;
  secretTypes?: string[];
  ruleMatched?: string;
}

export interface EventQueryFilters {
  search?: string;
  server?: string;
  severity?: Severity | '';
  decision?: Decision | '';
  limit?: number;
}

function computeEventHash(prevHash: string, row: {
  id: string;
  timestamp: string;
  serverName: string;
  method: string;
  toolName: string;
  direction: string;
  decision: string;
  severity: string;
  latencyMs: number;
  findingsJson: string;
  requestPreviewJson: string;
  responsePreviewJson: string;
  secretsRedacted: number;
  secretTypesJson: string;
  ruleMatched: string;
}): string {
  const material = [
    prevHash,
    row.id,
    row.timestamp,
    row.serverName,
    row.method,
    row.toolName,
    row.direction,
    row.decision,
    row.severity,
    String(row.latencyMs),
    row.findingsJson,
    row.requestPreviewJson,
    row.responsePreviewJson,
    String(row.secretsRedacted),
    row.secretTypesJson,
    row.ruleMatched,
  ].join('|');
  return crypto.createHash('sha256').update(material).digest('hex');
}

function rowToEvent(row: RawAuditRow): McpEvent {
  let findings: ThreatFinding[] = [];
  let requestPreview: unknown = null;
  let responsePreview: unknown = null;
  let secretTypes: string[] = [];
  try {
    findings = JSON.parse(row.findings_json);
  } catch {
    findings = [];
  }
  try {
    requestPreview = JSON.parse(row.request_preview);
  } catch {
    requestPreview = row.request_preview;
  }
  try {
    responsePreview = JSON.parse(row.response_preview);
  } catch {
    responsePreview = row.response_preview;
  }
  try {
    secretTypes = JSON.parse(row.secret_types_json);
  } catch {
    secretTypes = [];
  }
  return {
    id: row.id,
    seq: row.seq,
    timestamp: row.timestamp,
    serverName: row.server_name,
    method: row.method,
    toolName: row.tool_name,
    direction: row.direction as McpEvent['direction'],
    decision: row.decision as Decision,
    severity: row.severity as Severity,
    latencyMs: row.latency_ms,
    findings,
    requestPreview,
    responsePreview,
    secretsRedacted: row.secrets_redacted,
    secretTypes,
    ruleMatched: row.rule_matched ?? undefined,
    prevHash: row.prev_hash,
    eventHash: row.event_hash,
  };
}

export class AuditLedger {
  private readonly db: DatabaseSync;

  constructor(dbPath: string = getAuditDbPath()) {
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      CREATE TABLE IF NOT EXISTS audit_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        id TEXT NOT NULL UNIQUE,
        timestamp TEXT NOT NULL,
        server_name TEXT NOT NULL,
        method TEXT NOT NULL,
        tool_name TEXT NOT NULL,
        direction TEXT NOT NULL,
        decision TEXT NOT NULL,
        severity TEXT NOT NULL,
        latency_ms INTEGER NOT NULL,
        findings_json TEXT NOT NULL,
        request_preview TEXT NOT NULL,
        response_preview TEXT NOT NULL,
        secrets_redacted INTEGER NOT NULL DEFAULT 0,
        secret_types_json TEXT NOT NULL DEFAULT '[]',
        rule_matched TEXT,
        prev_hash TEXT NOT NULL,
        event_hash TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(seq DESC);
      CREATE INDEX IF NOT EXISTS idx_audit_server ON audit_events(server_name);
    `);
  }

  appendEvent(input: AppendEventInput): McpEvent {
    const id = input.id ?? crypto.randomUUID();
    const timestamp = input.timestamp ?? new Date().toISOString();

    // Always redact raw secrets before persisting to SQLite
    const reqSafe = redactPayload(input.requestPreview ?? null);
    const resSafe = redactPayload(input.responsePreview ?? null);
    const secretsRedacted = Math.max(
      input.secretsRedacted ?? 0,
      reqSafe.count + resSafe.count
    );
    const mergedTypes = new Set<string>([
      ...(input.secretTypes ?? []),
      ...reqSafe.types,
      ...resSafe.types,
    ]);

    const findingsJson = JSON.stringify(input.findings ?? []);
    const requestPreviewJson = JSON.stringify(reqSafe.redacted);
    const responsePreviewJson = JSON.stringify(resSafe.redacted);
    const secretTypesJson = JSON.stringify([...mergedTypes]);
    const ruleMatched = input.ruleMatched ?? '';

    const lastRow = this.db
      .prepare('SELECT event_hash FROM audit_events ORDER BY seq DESC LIMIT 1')
      .get() as { event_hash: string } | undefined;
    const prevHash = lastRow?.event_hash ?? GENESIS_HASH;

    const eventHash = computeEventHash(prevHash, {
      id,
      timestamp,
      serverName: input.serverName,
      method: input.method,
      toolName: input.toolName,
      direction: input.direction,
      decision: input.decision,
      severity: input.severity,
      latencyMs: Math.round(input.latencyMs),
      findingsJson,
      requestPreviewJson,
      responsePreviewJson,
      secretsRedacted,
      secretTypesJson,
      ruleMatched,
    });

    const stmt = this.db.prepare(`
      INSERT INTO audit_events (
        id, timestamp, server_name, method, tool_name, direction, decision,
        severity, latency_ms, findings_json, request_preview, response_preview,
        secrets_redacted, secret_types_json, rule_matched, prev_hash, event_hash
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const info = stmt.run(
      id,
      timestamp,
      input.serverName,
      input.method,
      input.toolName,
      input.direction,
      input.decision,
      input.severity,
      Math.round(input.latencyMs),
      findingsJson,
      requestPreviewJson,
      responsePreviewJson,
      secretsRedacted,
      secretTypesJson,
      ruleMatched || null,
      prevHash,
      eventHash
    );

    return {
      id,
      seq: Number(info.lastInsertRowid),
      timestamp,
      serverName: input.serverName,
      method: input.method,
      toolName: input.toolName,
      direction: input.direction,
      decision: input.decision,
      severity: input.severity,
      latencyMs: Math.round(input.latencyMs),
      findings: input.findings ?? [],
      requestPreview: reqSafe.redacted,
      responsePreview: resSafe.redacted,
      secretsRedacted,
      secretTypes: [...mergedTypes],
      ruleMatched: input.ruleMatched,
      prevHash,
      eventHash,
    };
  }

  queryEvents(filters: EventQueryFilters = {}): McpEvent[] {
    const clauses: string[] = [];
    const params: Array<string | number> = [];

    if (filters.server) {
      clauses.push('server_name = ?');
      params.push(filters.server);
    }
    if (filters.severity) {
      clauses.push('severity = ?');
      params.push(filters.severity);
    }
    if (filters.decision) {
      clauses.push('decision = ?');
      params.push(filters.decision);
    }
    if (filters.search) {
      clauses.push(
        '(tool_name LIKE ? OR server_name LIKE ? OR findings_json LIKE ? OR request_preview LIKE ? OR response_preview LIKE ?)'
      );
      const q = `%${filters.search}%`;
      params.push(q, q, q, q, q);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(filters.limit ?? 200, 1), 1000);
    const sql = `SELECT * FROM audit_events ${where} ORDER BY seq DESC LIMIT ?`;
    params.push(limit);

    const rows = this.db.prepare(sql).all(...params) as unknown as RawAuditRow[];
    return rows.map(rowToEvent);
  }

  getAllEventsAscending(): McpEvent[] {
    const rows = this.db
      .prepare('SELECT * FROM audit_events ORDER BY seq ASC')
      .all() as unknown as RawAuditRow[];
    return rows.map(rowToEvent);
  }

  getCounts(): {
    totalCalls: number;
    allowedCalls: number;
    blockedCalls: number;
    redactedCalls: number;
    mockedCalls: number;
    editedCalls: number;
    secretsRedactedTotal: number;
  } {
    const row = this.db
      .prepare(
        `SELECT
          COUNT(*) as total,
          SUM(CASE WHEN decision = 'allow' THEN 1 ELSE 0 END) as allowed,
          SUM(CASE WHEN decision = 'block' THEN 1 ELSE 0 END) as blocked,
          SUM(CASE WHEN decision = 'redact' THEN 1 ELSE 0 END) as redacted,
          SUM(CASE WHEN decision = 'mock' THEN 1 ELSE 0 END) as mocked,
          SUM(CASE WHEN decision = 'edited' THEN 1 ELSE 0 END) as edited,
          COALESCE(SUM(secrets_redacted), 0) as secrets
        FROM audit_events`
      )
      .get() as Record<string, number | null>;

    return {
      totalCalls: Number(row.total ?? 0),
      allowedCalls: Number(row.allowed ?? 0),
      blockedCalls: Number(row.blocked ?? 0),
      redactedCalls: Number(row.redacted ?? 0),
      mockedCalls: Number(row.mocked ?? 0),
      editedCalls: Number(row.edited ?? 0),
      secretsRedactedTotal: Number(row.secrets ?? 0),
    };
  }

  verifyChain(): AuditVerificationResult {
    const rows = this.db
      .prepare('SELECT * FROM audit_events ORDER BY seq ASC')
      .all() as unknown as RawAuditRow[];

    let expectedPrev = GENESIS_HASH;
    for (const row of rows) {
      if (row.prev_hash !== expectedPrev) {
        return {
          valid: false,
          totalEntries: rows.length,
          brokenAtSeq: row.seq,
          expectedHash: expectedPrev,
          actualHash: row.prev_hash,
          latestHash: expectedPrev,
          checkedAt: new Date().toISOString(),
        };
      }
      const recomputed = computeEventHash(row.prev_hash, {
        id: row.id,
        timestamp: row.timestamp,
        serverName: row.server_name,
        method: row.method,
        toolName: row.tool_name,
        direction: row.direction,
        decision: row.decision,
        severity: row.severity,
        latencyMs: row.latency_ms,
        findingsJson: row.findings_json,
        requestPreviewJson: row.request_preview,
        responsePreviewJson: row.response_preview,
        secretsRedacted: row.secrets_redacted,
        secretTypesJson: row.secret_types_json,
        ruleMatched: row.rule_matched ?? '',
      });
      if (recomputed !== row.event_hash) {
        return {
          valid: false,
          totalEntries: rows.length,
          brokenAtSeq: row.seq,
          expectedHash: recomputed,
          actualHash: row.event_hash,
          latestHash: row.event_hash,
          checkedAt: new Date().toISOString(),
        };
      }
      expectedPrev = row.event_hash;
    }

    return {
      valid: true,
      totalEntries: rows.length,
      latestHash: expectedPrev,
      checkedAt: new Date().toISOString(),
    };
  }

  /**
   * Exposed strictly for unit testing tamper detection.
   */
  unsafeGetRawDb(): DatabaseSync {
    return this.db;
  }

  close(): void {
    this.db.close();
  }
}
