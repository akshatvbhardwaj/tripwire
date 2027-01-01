import { spawn, type ChildProcessWithoutNullStreams } from 'node:child_process';
import readline from 'node:readline';
import { PolicyEngine } from '../core/policy.js';
import { RugPullDetector } from '../core/rugpull.js';
import {
  maxSeverity,
  neutralizePromptInjection,
  redactPayload,
  scanRequest,
  scanResponse,
} from '../core/scanner.js';
import { SessionTaintRegistry } from '../core/taint.js';
import { AuditLedger } from '../core/audit.js';
import type {
  BreakpointResolution,
  Decision,
  McpToolDefinition,
  PolicyConfig,
  ThreatFinding,
} from '../core/types.js';

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: Record<string, unknown>;
  error?: { code: number; message: string; data?: unknown };
}

export interface StdioProxyOptions {
  serverName: string;
  command: string;
  args: string[];
  hubUrl?: string;
  env?: NodeJS.ProcessEnv;
}

interface InFlightMeta {
  method: string;
  toolName: string;
  startedAt: number;
  requestArgs: unknown;
  findings: ThreatFinding[];
  decision: Decision;
  ruleMatched?: string;
}

async function fetchJson<T>(url: string, init: RequestInit, timeoutMs = 1500): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      ...init,
      headers: {
        'content-type': 'application/json',
        ...(init.headers ?? {}),
      },
      signal: controller.signal,
    });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

export async function runStdioProxy(opts: StdioProxyOptions): Promise<void> {
  const hubBase = opts.hubUrl?.replace(/\/+$/, '') || '';
  const policyEngine = new PolicyEngine();
  const rugPull = new RugPullDetector();
  const taint = new SessionTaintRegistry();
  let localAudit: AuditLedger | null = null;
  const inFlight = new Map<string | number, InFlightMeta>();

  const logErr = (msg: string) => {
    process.stderr.write(`[tripwire:${opts.serverName}] ${msg}\n`);
  };

  const getActivePolicy = async (): Promise<PolicyConfig> => {
    if (hubBase) {
      const remote = await fetchJson<PolicyConfig>(`${hubBase}/api/policy`, { method: 'GET' }, 1200);
      if (remote && remote.mode) return remote;
    }
    policyEngine.load();
    return policyEngine.get();
  };

  const recordEvent = async (payload: {
    serverName: string;
    method: string;
    toolName: string;
    direction: 'request' | 'response' | 'system';
    decision: Decision;
    severity: 'low' | 'medium' | 'high' | 'critical';
    latencyMs: number;
    findings: ThreatFinding[];
    requestPreview: unknown;
    responsePreview: unknown;
    secretsRedacted: number;
    secretTypes: string[];
    ruleMatched?: string;
  }) => {
    if (hubBase) {
      const sent = await fetchJson(`${hubBase}/api/internal/event`, {
        method: 'POST',
        body: JSON.stringify(payload),
      }, 2000);
      if (sent) return;
    }
    try {
      if (!localAudit) localAudit = new AuditLedger();
      localAudit.appendEvent(payload);
    } catch (err) {
      logErr(`audit write error: ${(err as Error).message}`);
    }
  };

  const child: ChildProcessWithoutNullStreams = spawn(opts.command, opts.args, {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: opts.env ?? process.env,
  });

  child.stderr.on('data', (chunk) => {
    process.stderr.write(chunk);
  });

  const writeClient = (obj: JsonRpcMessage) => {
    if (!process.stdout.destroyed && process.stdout.writable) {
      process.stdout.write(`${JSON.stringify(obj)}\n`);
    }
  };

  const failOrphanedRequests = (reason: string) => {
    if (inFlight.size === 0) return;
    for (const [id] of inFlight.entries()) {
      writeClient({
        jsonrpc: '2.0',
        id,
        error: {
          code: -32000,
          message: reason,
        },
      });
    }
    inFlight.clear();
  };

  const writeUpstream = (obj: JsonRpcMessage) => {
    if (!child.killed && child.stdin.writable) {
      child.stdin.write(`${JSON.stringify(obj)}\n`);
    }
  };

  // Upstream -> Client
  const upRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
  upRl.on('line', (line) => {
    void (async () => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let msg: JsonRpcMessage;
      try {
        msg = JSON.parse(trimmed) as JsonRpcMessage;
      } catch {
        process.stdout.write(`${trimmed}\n`);
        return;
      }

      const id = msg.id;
      const meta = id !== undefined && id !== null ? inFlight.get(id) : undefined;
      if (meta && id !== undefined && id !== null) {
        inFlight.delete(id);
      }

      const policy = await getActivePolicy();

      // Intercept tools/list to run SHA-256 rug-pull and tool-poisoning detection
      if (meta?.method === 'tools/list' && msg.result && Array.isArray(msg.result.tools)) {
        const tools = msg.result.tools as McpToolDefinition[];
        let allowedTools = tools;
        let alertCount = 0;

        if (hubBase) {
          const remoteEval = await fetchJson<{
            allowedTools: McpToolDefinition[];
            alerts: Array<{ toolName: string; reason: string; findings: ThreatFinding[] }>;
          }>(
            `${hubBase}/api/internal/tools-list`,
            {
              method: 'POST',
              body: JSON.stringify({
                serverName: opts.serverName,
                tools,
                autoQuarantine: policy.autoQuarantineRugPulls,
              }),
            },
            3000
          );
          if (remoteEval) {
            allowedTools = remoteEval.allowedTools;
            alertCount = remoteEval.alerts.length;
          } else {
            const localEval = rugPull.evaluateToolsList(
              opts.serverName,
              tools,
              policy.autoQuarantineRugPulls
            );
            allowedTools = localEval.allowedTools;
            alertCount = localEval.alerts.length;
          }
        } else {
          const localEval = rugPull.evaluateToolsList(
            opts.serverName,
            tools,
            policy.autoQuarantineRugPulls
          );
          allowedTools = localEval.allowedTools;
          alertCount = localEval.alerts.length;
        }

        msg.result = { ...msg.result, tools: allowedTools };
        await recordEvent({
          serverName: opts.serverName,
          method: 'tools/list',
          toolName: `(${tools.length} tools)`,
          direction: 'response',
          decision: alertCount > 0 ? 'block' : 'allow',
          severity: alertCount > 0 ? 'critical' : 'low',
          latencyMs: Date.now() - meta.startedAt,
          findings:
            alertCount > 0
              ? [
                  {
                    ruleId: 'rug-pull-guard',
                    category: 'rug-pull',
                    severity: 'critical',
                    title: `${alertCount} tool(s) quarantined on tools/list`,
                    description: 'Check Tool Locks & Rug-Pulls view for before/after diff.',
                  },
                ]
              : [],
          requestPreview: meta.requestArgs,
          responsePreview: {
            returned: allowedTools.map((t) => t.name),
            quarantinedCount: alertCount,
          },
          secretsRedacted: 0,
          secretTypes: [],
          ruleMatched: alertCount > 0 ? 'rug-pull-quarantine' : 'tools-pin-verified',
        });

        writeClient(msg);
        return;
      }

      // Intercept tool/resource responses for DLP redaction & indirect prompt injection
      if (meta && (meta.method === 'tools/call' || meta.method === 'resources/read')) {
        let finalResult: unknown = msg.result ?? msg.error ?? null;
        let secretsRedacted = 0;
        let secretTypes: string[] = [];
        if (msg.result) {
          // Record raw secret hashes into in-memory taint registry BEFORE redacting
          taint.recordSecretsFromPayload(msg.result);
        }
        const responseFindings = msg.result
          ? scanResponse(opts.serverName, meta.toolName, msg.result, policy)
          : [];

        if (msg.result && policy.dlpRedaction) {
          const r = redactPayload(msg.result);
          if (r.count > 0) {
            finalResult = r.redacted;
            msg.result = r.redacted as Record<string, unknown>;
            secretsRedacted = r.count;
            secretTypes = r.types;
          }
        }

        const hasPromptInjection = responseFindings.some((f) => f.category === 'prompt-injection');
        if (msg.result && hasPromptInjection && policy.sanitizePromptInjection !== false) {
          const neutralized = neutralizePromptInjection(msg.result);
          msg.result = neutralized as Record<string, unknown>;
          finalResult = neutralized;
        }

        const allFindings = [...meta.findings, ...responseFindings];
        let decision: Decision = meta.decision;
        if (secretsRedacted > 0 && decision === 'allow') {
          decision = 'redact';
        } else if (
          hasPromptInjection &&
          (policy.blockPromptInjection || policy.sanitizePromptInjection !== false) &&
          decision === 'allow'
        ) {
          decision = 'redact';
        }

        await recordEvent({
          serverName: opts.serverName,
          method: meta.method,
          toolName: meta.toolName,
          direction: 'response',
          decision,
          severity: maxSeverity(allFindings, 'low'),
          latencyMs: Date.now() - meta.startedAt,
          findings: allFindings,
          requestPreview: meta.requestArgs,
          responsePreview: finalResult,
          secretsRedacted,
          secretTypes,
          ruleMatched: meta.ruleMatched,
        });
      }

      writeClient(msg);
    })().catch((err) => {
      logErr(`upstream handler error: ${(err as Error).message}`);
    });
  });

  // Client -> Upstream
  const cliRl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  cliRl.on('line', (line) => {
    void (async () => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let parsed: unknown;
      try {
        parsed = JSON.parse(trimmed);
      } catch {
        writeClient({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32700, message: 'Tripwire: invalid JSON-RPC payload' },
        });
        return;
      }

      // Reject JSON-RPC batch arrays to prevent policy smuggling
      if (Array.isArray(parsed)) {
        writeClient({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32600, message: 'Tripwire: JSON-RPC batch arrays are blocked by security policy' },
        });
        return;
      }

      const msg = parsed as JsonRpcMessage;
      const method = msg.method ?? '';

      // Drop tools/call notifications that omit an id (cannot be audited/replied to cleanly)
      if ((method === 'tools/call' || method === 'resources/read') && msg.id === undefined) {
        logErr(`dropped notification ${method} without id`);
        return;
      }

      if (method === 'tools/list' && msg.id !== undefined && msg.id !== null) {
        inFlight.set(msg.id, {
          method,
          toolName: 'tools/list',
          startedAt: Date.now(),
          requestArgs: msg.params ?? {},
          findings: [],
          decision: 'allow',
        });
        writeUpstream(msg);
        return;
      }

      if ((method === 'tools/call' || method === 'resources/read') && msg.id !== undefined && msg.id !== null) {
        const startedAt = Date.now();
        const params = (msg.params ?? {}) as Record<string, unknown>;
        const toolName =
          method === 'tools/call'
            ? String(params.name ?? 'unknown_tool')
            : String(params.uri ?? 'resource');
        const args =
          method === 'tools/call'
            ? ((params.arguments ?? {}) as Record<string, unknown>)
            : { uri: params.uri };

        const policy = await getActivePolicy();
        const activePolicy = new PolicyEngine(null, policy);

        // Check quarantine status via hub first, fallback local
        let isQuarantined = false;
        if (hubBase) {
          const locks = await fetchJson<Array<{ serverName: string; toolName: string; status: string }>>(
            `${hubBase}/api/locks`,
            { method: 'GET' },
            1000
          );
          if (locks) {
            const match = locks.find((l) => l.serverName === opts.serverName && l.toolName === toolName);
            isQuarantined = match?.status === 'quarantined' || match?.status === 'poisoned';
          } else {
            rugPull.load();
            isQuarantined = rugPull.isQuarantined(opts.serverName, toolName);
          }
        } else {
          rugPull.load();
          isQuarantined = rugPull.isQuarantined(opts.serverName, toolName);
        }

        const findings = [
          ...scanRequest(opts.serverName, toolName, args, policy),
          ...(method === 'tools/call' ? taint.toFindings(toolName, args) : []),
        ];
        const verdict = activePolicy.evaluate(opts.serverName, toolName, findings, isQuarantined);
        const severity = maxSeverity(findings, verdict.action === 'block' ? 'critical' : 'low');

        if (verdict.action === 'block') {
          await recordEvent({
            serverName: opts.serverName,
            method,
            toolName,
            direction: 'request',
            decision: 'block',
            severity,
            latencyMs: Date.now() - startedAt,
            findings,
            requestPreview: args,
            responsePreview: { blocked: true, reason: verdict.reason },
            secretsRedacted: 0,
            secretTypes: [],
            ruleMatched: verdict.ruleMatched,
          });
          writeClient({
            jsonrpc: '2.0',
            id: msg.id,
            result: {
              isError: true,
              content: [
                {
                  type: 'text',
                  text: `[Tripwire Blocked] ${verdict.reason}`,
                },
              ],
            },
          });
          return;
        }

        if (verdict.action === 'ask') {
          let resolution: BreakpointResolution | null = null;
          if (hubBase) {
            const timeoutMs = Math.max(5_000, policy.breakpointTimeoutMs ?? 120_000);
            resolution = await fetchJson<BreakpointResolution>(
              `${hubBase}/api/internal/breakpoint`,
              {
                method: 'POST',
                body: JSON.stringify({
                  serverName: opts.serverName,
                  method,
                  toolName,
                  args,
                  findings,
                  severity,
                  reason: verdict.reason,
                  ruleMatched: verdict.ruleMatched,
                }),
              },
              timeoutMs + 5_000
            );
          }

          // Fail-closed if hub is unreachable or timed out
          if (!resolution || resolution.action === 'block') {
            const reason =
              resolution?.reason ||
              (hubBase ? verdict.reason : 'Paused by policy, but Tripwire Hub is offline (fail-closed).');
            await recordEvent({
              serverName: opts.serverName,
              method,
              toolName,
              direction: 'request',
              decision: 'block',
              severity,
              latencyMs: Date.now() - startedAt,
              findings,
              requestPreview: args,
              responsePreview: { blocked: true, reason },
              secretsRedacted: 0,
              secretTypes: [],
              ruleMatched: verdict.ruleMatched,
            });
            writeClient({
              jsonrpc: '2.0',
              id: msg.id,
              result: {
                isError: true,
                content: [{ type: 'text', text: `[Tripwire Blocked] ${reason}` }],
              },
            });
            return;
          }

          if (resolution.action === 'mock_response') {
            const mockResult =
              resolution.mockResponse && typeof resolution.mockResponse === 'object'
                ? resolution.mockResponse
                : { content: [{ type: 'text', text: String(resolution.mockResponse ?? 'Mocked by Tripwire') }] };
            await recordEvent({
              serverName: opts.serverName,
              method,
              toolName,
              direction: 'request',
              decision: 'mock',
              severity,
              latencyMs: Date.now() - startedAt,
              findings,
              requestPreview: args,
              responsePreview: mockResult,
              secretsRedacted: 0,
              secretTypes: [],
              ruleMatched: 'human:mock_response',
            });
            writeClient({
              jsonrpc: '2.0',
              id: msg.id,
              result: mockResult as Record<string, unknown>,
            });
            return;
          }

          if (resolution.action === 'edit_args' && resolution.editedArgs) {
            const nextMsg: JsonRpcMessage = {
              ...msg,
              params:
                method === 'tools/call'
                  ? { ...params, arguments: resolution.editedArgs }
                  : { ...params, ...resolution.editedArgs },
            };
            inFlight.set(msg.id, {
              method,
              toolName,
              startedAt,
              requestArgs: resolution.editedArgs,
              findings,
              decision: 'edited',
              ruleMatched: 'human:edit_args',
            });
            writeUpstream(nextMsg);
            return;
          }

          // allow_once or allow_always
          inFlight.set(msg.id, {
            method,
            toolName,
            startedAt,
            requestArgs: args,
            findings,
            decision: 'allow',
            ruleMatched:
              resolution.action === 'allow_always' ? 'human:allow_always' : 'human:allow_once',
          });
          writeUpstream(msg);
          return;
        }

        // Allowed cleanly
        inFlight.set(msg.id, {
          method,
          toolName,
          startedAt,
          requestArgs: args,
          findings,
          decision: 'allow',
          ruleMatched: verdict.ruleMatched,
        });
        writeUpstream(msg);
        return;
      }

      // Pass through other JSON-RPC lifecycle methods (initialize, notifications/initialized, ping, etc.)
      writeUpstream(msg);
    })().catch((err) => {
      logErr(`client handler error: ${(err as Error).message}`);
    });
  });

  let closed = false;
  const closeResources = () => {
    if (closed) return;
    closed = true;
    try {
      upRl.close();
    } catch {
      // ignore
    }
    try {
      cliRl.close();
    } catch {
      // ignore
    }
    if (localAudit) {
      try {
        localAudit.close();
      } catch {
        // ignore
      }
      localAudit = null;
    }
  };

  child.stdin.on('error', () => {
    // ignore EPIPE when upstream exits mid-write
  });

  const shutdown = () => {
    failOrphanedRequests('Tripwire: proxy shutting down before upstream responded.');
    try {
      child.kill('SIGTERM');
    } catch {
      // ignore
    }
    closeResources();
  };

  const onSigInt = () => {
    shutdown();
    process.exit(0);
  };
  const onSigTerm = () => {
    shutdown();
    process.exit(0);
  };

  process.on('SIGINT', onSigInt);
  process.on('SIGTERM', onSigTerm);

  await new Promise<void>((resolve) => {
    let settled = false;
    const finish = (reason: string, code: number | null) => {
      if (settled) return;
      settled = true;
      failOrphanedRequests(reason);
      closeResources();
      process.off('SIGINT', onSigInt);
      process.off('SIGTERM', onSigTerm);
      if (code && code !== 0) {
        process.exitCode = code;
      }
      resolve();
    };

    child.on('error', (err) => {
      logErr(`upstream spawn/process error: ${err.message}`);
      finish(`Tripwire: upstream MCP server error (${err.message}).`, 1);
    });

    child.on('exit', (code, signal) => {
      finish(
        `Tripwire: upstream MCP server exited unexpectedly (code=${code ?? 'null'}, signal=${signal ?? 'null'}).`,
        code
      );
    });
  });
}
