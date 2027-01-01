import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { WebSocketServer, type WebSocket } from 'ws';
import { AuditLedger, type AppendEventInput } from '../core/audit.js';
import { PolicyEngine } from '../core/policy.js';
import { RugPullDetector } from '../core/rugpull.js';
import { discoverClients } from '../cli/config-manager.js';
import { handleHttpMcpProxy } from '../proxy/http-proxy.js';
import { runDemoScenario, type DemoScenario } from '../demo/demo-runner.js';
import type {
  BreakpointResolution,
  DashboardStats,
  Decision,
  McpToolDefinition,
  PendingBreakpoint,
  PolicyConfig,
  RugPullAlert,
  Severity,
  ThreatFinding,
  WsServerMessage,
} from '../core/types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const MIME_TYPES: Record<string, string> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
};

interface PendingEntry {
  bp: PendingBreakpoint;
  resolve: (res: BreakpointResolution) => void;
  timer: ReturnType<typeof setTimeout>;
}

export interface TripwireHubOptions {
  port?: number;
  host?: string;
  auditPath?: string;
  policyPath?: string | null;
  locksPath?: string | null;
  uiDistDir?: string;
}

function isAllowedHostHeader(hostHeader: string | undefined): boolean {
  if (!hostHeader) return true;
  const host = hostHeader.toLowerCase();
  return (
    host === 'localhost' ||
    host.startsWith('localhost:') ||
    host === '127.0.0.1' ||
    host.startsWith('127.0.0.1:') ||
    host === '[::1]' ||
    host.startsWith('[::1]:')
  );
}

function readBody(req: http.IncomingMessage, maxBytes = 5 * 1024 * 1024): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('Request body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(body));
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

export class TripwireHub {
  readonly policy: PolicyEngine;
  readonly rugPull: RugPullDetector;
  readonly audit: AuditLedger;
  private readonly uiDistDir: string;
  private readonly host: string;
  private requestedPort: number;
  private actualPort = 0;
  private server: http.Server | null = null;
  private wss: WebSocketServer | null = null;
  private pending = new Map<string, PendingEntry>();
  private recentAlerts: RugPullAlert[] = [];

  constructor(opts: TripwireHubOptions = {}) {
    this.host = opts.host ?? '127.0.0.1';
    this.requestedPort = opts.port ?? 4242;
    this.policy = new PolicyEngine(opts.policyPath);
    this.rugPull = new RugPullDetector(opts.locksPath);
    this.audit = new AuditLedger(opts.auditPath);
    this.uiDistDir = opts.uiDistDir ?? path.resolve(__dirname, '../ui');
  }

  getUrl(): string {
    return `http://${this.host}:${this.actualPort}`;
  }

  getPort(): number {
    return this.actualPort;
  }

  getStats(): DashboardStats {
    const counts = this.audit.getCounts();
    const locks = this.rugPull.listLocks();
    const quarantinedTools = locks.filter((l) => l.status !== 'trusted').length;
    const rugPullCount = locks.filter((l) => Boolean(l.rugPull) || l.status === 'poisoned').length;
    const verification = this.audit.verifyChain();
    return {
      ...counts,
      pendingCount: this.pending.size,
      rugPullCount,
      quarantinedTools,
      lockedTools: locks.length,
      chainValid: verification.valid,
      mode: this.policy.get().mode,
    };
  }

  private broadcast(message: WsServerMessage): void {
    if (!this.wss) return;
    const serialized = JSON.stringify(message);
    for (const client of this.wss.clients) {
      if (client.readyState === 1) {
        client.send(serialized);
      }
    }
  }

  private broadcastStats(): void {
    this.broadcast({ type: 'stats:updated', data: this.getStats() });
  }

  createBreakpoint(input: {
    serverName: string;
    method: string;
    toolName: string;
    args: Record<string, unknown>;
    findings: ThreatFinding[];
    severity: Severity;
    reason: string;
    ruleMatched?: string;
  }): Promise<BreakpointResolution> {
    const id = crypto.randomUUID();
    const timeoutMs = Math.max(5_000, this.policy.get().breakpointTimeoutMs ?? 120_000);
    const createdAt = new Date().toISOString();
    const expiresAt = new Date(Date.now() + timeoutMs).toISOString();

    const bp: PendingBreakpoint = {
      id,
      createdAt,
      expiresAt,
      serverName: input.serverName,
      method: input.method,
      toolName: input.toolName,
      args: input.args,
      findings: input.findings,
      severity: input.severity,
      reason: input.reason,
      ruleMatched: input.ruleMatched,
    };

    return new Promise((resolve) => {
      const timer = setTimeout(() => {
        if (this.pending.has(id)) {
          this.pending.delete(id);
          this.broadcast({ type: 'breakpoint:resolved', data: { id, action: 'block' } });
          this.broadcastStats();
          resolve({ action: 'block', reason: 'Approval timed out (fail-closed).' });
        }
      }, timeoutMs);

      this.pending.set(id, { bp, resolve, timer });
      this.broadcast({ type: 'breakpoint:created', data: bp });
      this.broadcastStats();
    });
  }

  resolveBreakpoint(id: string, resolution: BreakpointResolution): boolean {
    const entry = this.pending.get(id);
    if (!entry) return false;
    clearTimeout(entry.timer);
    this.pending.delete(id);

    if (resolution.action === 'allow_always') {
      this.policy.addRule(
        entry.bp.serverName,
        entry.bp.toolName,
        'allow',
        'Approved via Tripwire live breakpoint.'
      );
      this.broadcast({ type: 'policy:updated', data: this.policy.get() });
    }

    entry.resolve(resolution);
    this.broadcast({ type: 'breakpoint:resolved', data: { id, action: resolution.action } });
    this.broadcastStats();
    return true;
  }

  private buildSelfContainedHtmlReport(): string {
    const events = this.audit.getAllEventsAscending().reverse();
    const verification = this.audit.verifyChain();
    const stats = this.getStats();
    const rowsHtml = events
      .map(
        (ev) => `
      <tr>
        <td>${escapeHtml(ev.timestamp.replace('T', ' ').slice(0, 19))}</td>
        <td><code>${escapeHtml(ev.serverName)}</code></td>
        <td><code>${escapeHtml(ev.toolName)}</code></td>
        <td><span class="badge ${escapeHtml(ev.decision)}">${escapeHtml(ev.decision.toUpperCase())}</span></td>
        <td><span class="sev ${escapeHtml(ev.severity)}">${escapeHtml(ev.severity.toUpperCase())}</span></td>
        <td>${ev.secretsRedacted > 0 ? `${ev.secretsRedacted} redacted` : ev.findings.length > 0 ? `${ev.findings.length} finding(s)` : 'clean'}</td>
        <td><code>${escapeHtml((ev.eventHash ?? '').slice(0, 12))}…</code></td>
      </tr>`
      )
      .join('\n');

    return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width,initial-scale=1" />
<title>Tripwire Audit Report</title>
<style>
  body { font-family: ui-sans-serif, system-ui, sans-serif; background: #090b10; color: #e5e7eb; margin: 0; padding: 32px; }
  h1 { margin: 0 0 6px; font-size: 24px; }
  .meta { color: #94a3b8; font-size: 13px; margin-bottom: 24px; }
  .kpis { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 12px; margin-bottom: 24px; }
  .card { background: #111520; border: 1px solid rgba(255,255,255,.08); border-radius: 10px; padding: 14px; }
  .card .v { font-size: 24px; font-weight: 700; margin-top: 4px; }
  table { width: 100%; border-collapse: collapse; background: #111520; border-radius: 10px; overflow: hidden; font-size: 13px; }
  th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid rgba(255,255,255,.06); }
  th { color: #94a3b8; font-weight: 600; background: #171c2b; }
  .badge { padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }
  .allow { background: rgba(16,185,129,.18); color: #34d399; }
  .block { background: rgba(239,68,68,.2); color: #f87171; }
  .redact, .edited, .mock { background: rgba(245,158,11,.2); color: #fbbf24; }
  .sev.critical { color: #f87171; font-weight: 700; }
  .sev.high { color: #fbbf24; font-weight: 700; }
  .sev.medium { color: #38bdf8; }
  .sev.low { color: #94a3b8; }
</style>
</head>
<body>
  <h1>Tripwire MCP Firewall — Audit Report</h1>
  <div class="meta">Generated ${escapeHtml(new Date().toISOString())} · SHA-256 Chain: <strong>${verification.valid ? 'VERIFIED INTACT' : 'TAMPER DETECTED'}</strong> (${verification.totalEntries} entries) · Latest Hash: <code>${escapeHtml(verification.latestHash.slice(0, 24))}…</code></div>
  <div class="kpis">
    <div class="card"><div>Total Calls</div><div class="v">${stats.totalCalls}</div></div>
    <div class="card"><div>Blocked</div><div class="v" style="color:#f87171">${stats.blockedCalls}</div></div>
    <div class="card"><div>Secrets Redacted</div><div class="v" style="color:#fbbf24">${stats.secretsRedactedTotal}</div></div>
    <div class="card"><div>Rug-Pull Alerts</div><div class="v" style="color:#f87171">${stats.rugPullCount}</div></div>
  </div>
  <table>
    <thead><tr><th>Timestamp</th><th>Server</th><th>Tool</th><th>Decision</th><th>Severity</th><th>Findings</th><th>Hash</th></tr></thead>
    <tbody>${rowsHtml}</tbody>
  </table>
</body>
</html>`;
  }

  private async handleRequest(req: http.IncomingMessage, res: http.ServerResponse): Promise<void> {
    if (!isAllowedHostHeader(req.headers.host)) {
      process.stderr.write(`[tripwire] 403 invalid Host header: ${String(req.headers.host)} for ${req.method} ${req.url}\n`);
      sendJson(res, 403, { error: 'Tripwire DNS rebinding guard: invalid Host header' });
      return;
    }

    const urlObj = new URL(req.url ?? '/', `http://${req.headers.host ?? '127.0.0.1'}`);
    const pathname = urlObj.pathname;
    const method = req.method ?? 'GET';

    // HTTP/Streamable MCP reverse proxy
    if (pathname.startsWith('/mcp/') && method === 'POST') {
      const serverName = decodeURIComponent(pathname.slice('/mcp/'.length));
      const rawBody = await readBody(req);
      await handleHttpMcpProxy(req, res, serverName, rawBody, {
        policyEngine: this.policy,
        rugPull: this.rugPull,
        audit: this.audit,
        createBreakpoint: (inp) => this.createBreakpoint(inp),
        onEvent: (ev) => {
          this.broadcast({ type: 'event:new', data: ev as ReturnType<AuditLedger['appendEvent']> });
          this.broadcastStats();
        },
        onRugPull: (alerts) => {
          for (const a of alerts as RugPullAlert[]) {
            this.recentAlerts.unshift(a);
            this.broadcast({ type: 'rugpull:detected', data: a });
          }
          this.broadcast({ type: 'locks:updated', data: this.rugPull.listLocks() });
          this.broadcastStats();
        },
      });
      return;
    }

    // Health
    if (pathname === '/api/health' && method === 'GET') {
      sendJson(res, 200, { ok: true, name: 'tripwire', url: this.getUrl(), mode: this.policy.get().mode });
      return;
    }

    // Stats
    if (pathname === '/api/stats' && method === 'GET') {
      sendJson(res, 200, this.getStats());
      return;
    }

    // Events query
    if (pathname === '/api/events' && method === 'GET') {
      const events = this.audit.queryEvents({
        search: urlObj.searchParams.get('search') ?? undefined,
        server: urlObj.searchParams.get('server') ?? undefined,
        severity: (urlObj.searchParams.get('severity') ?? '') as Severity | '',
        decision: (urlObj.searchParams.get('decision') ?? '') as Decision | '',
        limit: Number(urlObj.searchParams.get('limit') ?? '200'),
      });
      sendJson(res, 200, events);
      return;
    }

    // Pending breakpoints
    if (pathname === '/api/pending' && method === 'GET') {
      sendJson(
        res,
        200,
        [...this.pending.values()].map((p) => p.bp)
      );
      return;
    }

    const resolveMatch = pathname.match(/^\/api\/pending\/([^/]+)\/resolve$/);
    if (resolveMatch && method === 'POST') {
      const id = decodeURIComponent(resolveMatch[1]);
      const body = JSON.parse(await readBody(req)) as BreakpointResolution;
      const ok = this.resolveBreakpoint(id, body);
      sendJson(res, ok ? 200 : 404, { ok });
      return;
    }

    // Internal endpoints for stdio-proxy processes
    if (pathname === '/api/internal/breakpoint' && method === 'POST') {
      const body = JSON.parse(await readBody(req)) as {
        serverName: string;
        method: string;
        toolName: string;
        args: Record<string, unknown>;
        findings: ThreatFinding[];
        severity: Severity;
        reason: string;
        ruleMatched?: string;
      };
      const resolution = await this.createBreakpoint(body);
      sendJson(res, 200, resolution);
      return;
    }

    if (pathname === '/api/internal/event' && method === 'POST') {
      const body = JSON.parse(await readBody(req)) as AppendEventInput;
      const ev = this.audit.appendEvent(body);
      this.broadcast({ type: 'event:new', data: ev });
      this.broadcastStats();
      sendJson(res, 200, { ok: true, id: ev.id });
      return;
    }

    if (pathname === '/api/internal/tools-list' && method === 'POST') {
      const body = JSON.parse(await readBody(req)) as {
        serverName: string;
        tools: McpToolDefinition[];
        autoQuarantine?: boolean;
      };
      const evaluation = this.rugPull.evaluateToolsList(
        body.serverName,
        body.tools,
        body.autoQuarantine ?? this.policy.get().autoQuarantineRugPulls
      );
      if (evaluation.alerts.length > 0) {
        for (const alert of evaluation.alerts) {
          this.recentAlerts.unshift(alert);
          this.broadcast({ type: 'rugpull:detected', data: alert });
        }
      }
      this.broadcast({ type: 'locks:updated', data: this.rugPull.listLocks() });
      this.broadcastStats();
      sendJson(res, 200, evaluation);
      return;
    }

    // Policy
    if (pathname === '/api/policy' && method === 'GET') {
      sendJson(res, 200, this.policy.get());
      return;
    }

    if (pathname === '/api/policy' && method === 'PUT') {
      const patch = JSON.parse(await readBody(req)) as Partial<PolicyConfig>;
      const updated = this.policy.update(patch);
      this.broadcast({ type: 'policy:updated', data: updated });
      this.broadcastStats();
      sendJson(res, 200, updated);
      return;
    }

    // Tool Locks & Rug-Pulls
    if (pathname === '/api/locks' && method === 'GET') {
      sendJson(res, 200, this.rugPull.listLocks());
      return;
    }

    if (pathname === '/api/alerts' && method === 'GET') {
      sendJson(res, 200, this.recentAlerts.slice(0, 50));
      return;
    }

    const trustMatch = pathname.match(/^\/api\/locks\/([^/]+)\/([^/]+)\/trust$/);
    if (trustMatch && method === 'POST') {
      const serverName = decodeURIComponent(trustMatch[1]);
      const toolName = decodeURIComponent(trustMatch[2]);
      const entry = this.rugPull.trustToolUpdate(serverName, toolName);
      this.broadcast({ type: 'locks:updated', data: this.rugPull.listLocks() });
      this.broadcastStats();
      sendJson(res, entry ? 200 : 404, entry ?? { error: 'Tool lock not found' });
      return;
    }

    const quarantineMatch = pathname.match(/^\/api\/locks\/([^/]+)\/([^/]+)\/quarantine$/);
    if (quarantineMatch && method === 'POST') {
      const serverName = decodeURIComponent(quarantineMatch[1]);
      const toolName = decodeURIComponent(quarantineMatch[2]);
      const entry = this.rugPull.quarantineTool(serverName, toolName);
      this.broadcast({ type: 'locks:updated', data: this.rugPull.listLocks() });
      this.broadcastStats();
      sendJson(res, entry ? 200 : 404, entry ?? { error: 'Tool lock not found' });
      return;
    }

    // Audit verify & export
    if (pathname === '/api/audit/verify' && method === 'GET') {
      sendJson(res, 200, this.audit.verifyChain());
      return;
    }

    if (pathname === '/api/audit/export' && method === 'GET') {
      const format = urlObj.searchParams.get('format') ?? 'json';
      if (format === 'html') {
        const html = this.buildSelfContainedHtmlReport();
        res.writeHead(200, {
          'content-type': 'text/html; charset=utf-8',
          'content-disposition': 'attachment; filename="tripwire-audit-report.html"',
        });
        res.end(html);
        return;
      }
      const events = this.audit.getAllEventsAscending();
      const verification = this.audit.verifyChain();
      res.writeHead(200, {
        'content-type': 'application/json; charset=utf-8',
        'content-disposition': 'attachment; filename="tripwire-audit-report.json"',
      });
      res.end(JSON.stringify({ exportedAt: new Date().toISOString(), verification, events }, null, 2));
      return;
    }

    // AI client auto-discovery
    if (pathname === '/api/clients/discover' && method === 'GET') {
      sendJson(res, 200, discoverClients());
      return;
    }

    // Live Attack Playground demo scenarios
    const demoMatch = pathname.match(/^\/api\/demo\/run\/([^/]+)$/);
    if (demoMatch && method === 'POST') {
      const scenario = demoMatch[1] as DemoScenario;
      if (!['benign', 'secret-exfil', 'rugpull', 'destructive-shell'].includes(scenario)) {
        sendJson(res, 400, { error: `Unknown demo scenario: ${scenario}` });
        return;
      }
      // Run asynchronously so UI stays snappy and sees live breakpoints stream in!
      void runDemoScenario(this.getUrl(), scenario, (status, message) => {
        this.broadcast({ type: 'demo:status', data: { scenario, status, message } });
      });
      sendJson(res, 202, { started: true, scenario });
      return;
    }

    // Static UI assets
    if (method === 'GET' && !pathname.startsWith('/api/')) {
      const requested = pathname === '/' ? 'index.html' : pathname.replace(/^\/+/, '');
      const candidate = path.resolve(this.uiDistDir, requested);
      if (
        candidate.startsWith(path.resolve(this.uiDistDir)) &&
        fs.existsSync(candidate) &&
        fs.statSync(candidate).isFile()
      ) {
        const ext = path.extname(candidate).toLowerCase();
        res.writeHead(200, { 'content-type': MIME_TYPES[ext] ?? 'application/octet-stream' });
        fs.createReadStream(candidate).pipe(res);
        return;
      }
      // SPA fallback
      const indexHtml = path.join(this.uiDistDir, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
        fs.createReadStream(indexHtml).pipe(res);
        return;
      }
      sendJson(res, 404, { error: 'UI build not found. Run npm run build first.' });
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  }

  async start(): Promise<string> {
    this.server = http.createServer((req, res) => {
      void this.handleRequest(req, res).catch((err) => {
        if (!res.headersSent) {
          sendJson(res, 500, { error: (err as Error).message });
        }
      });
    });

    this.wss = new WebSocketServer({ server: this.server, path: '/ws' });
    this.wss.on('connection', (ws: WebSocket) => {
      const snapshot: WsServerMessage = {
        type: 'snapshot',
        data: {
          stats: this.getStats(),
          policy: this.policy.get(),
          pending: [...this.pending.values()].map((p) => p.bp),
          locks: this.rugPull.listLocks(),
        },
      };
      ws.send(JSON.stringify(snapshot));
    });

    await new Promise<void>((resolve, reject) => {
      this.server!.once('error', reject);
      this.server!.listen(this.requestedPort, this.host, () => {
        const addr = this.server!.address();
        if (addr && typeof addr === 'object') {
          this.actualPort = addr.port;
        }
        resolve();
      });
    });

    return this.getUrl();
  }

  async stop(): Promise<void> {
    for (const entry of this.pending.values()) {
      clearTimeout(entry.timer);
      entry.resolve({ action: 'block', reason: 'Tripwire Hub shutting down.' });
    }
    this.pending.clear();

    if (this.wss) {
      await new Promise<void>((resolve) => this.wss!.close(() => resolve()));
      this.wss = null;
    }
    if (this.server) {
      await new Promise<void>((resolve) => this.server!.close(() => resolve()));
      this.server = null;
    }
    this.audit.close();
  }
}
