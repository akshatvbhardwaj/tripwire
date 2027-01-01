import type http from 'node:http';
import { maxSeverity, redactPayload, scanRequest, scanResponse } from '../core/scanner.js';
import type { McpToolDefinition, PolicyConfig, BreakpointResolution, ThreatFinding } from '../core/types.js';
import type { PolicyEngine } from '../core/policy.js';
import type { RugPullDetector } from '../core/rugpull.js';
import type { AuditLedger } from '../core/audit.js';

export interface HttpProxyDeps {
  policyEngine: PolicyEngine;
  rugPull: RugPullDetector;
  audit: AuditLedger;
  createBreakpoint: (input: {
    serverName: string;
    method: string;
    toolName: string;
    args: Record<string, unknown>;
    findings: ThreatFinding[];
    severity: 'low' | 'medium' | 'high' | 'critical';
    reason: string;
    ruleMatched?: string;
  }) => Promise<BreakpointResolution>;
  onEvent: (event: unknown) => void;
  onRugPull: (alerts: unknown[]) => void;
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' });
  res.end(JSON.stringify(body));
}

export async function handleHttpMcpProxy(
  req: http.IncomingMessage,
  res: http.ServerResponse,
  serverName: string,
  rawBody: string,
  deps: HttpProxyDeps
): Promise<void> {
  const policy: PolicyConfig = deps.policyEngine.get();
  const upstreamUrl = policy.httpUpstreams[serverName];
  if (!upstreamUrl) {
    sendJson(res, 404, { error: `Unknown HTTP MCP upstream "${serverName}". Configure it in Policy > httpUpstreams.` });
    return;
  }

  let msg: Record<string, unknown>;
  try {
    const parsed = JSON.parse(rawBody);
    if (Array.isArray(parsed)) {
      sendJson(res, 400, {
        jsonrpc: '2.0',
        id: null,
        error: { code: -32600, message: 'Tripwire: JSON-RPC batch arrays are blocked.' },
      });
      return;
    }
    msg = parsed as Record<string, unknown>;
  } catch {
    sendJson(res, 400, { error: 'Invalid JSON body' });
    return;
  }

  const startedAt = Date.now();
  const method = String(msg.method ?? '');
  const id = msg.id ?? null;
  const params = (msg.params ?? {}) as Record<string, unknown>;
  let outboundBody = msg;
  let toolName = method;
  let findings: ThreatFinding[] = [];
  let decision: 'allow' | 'block' | 'redact' | 'mock' | 'edited' = 'allow';
  let ruleMatched: string | undefined;

  if (method === 'tools/call' || method === 'resources/read') {
    toolName = method === 'tools/call' ? String(params.name ?? 'unknown_tool') : String(params.uri ?? 'resource');
    const args = (method === 'tools/call' ? (params.arguments ?? {}) : { uri: params.uri }) as Record<string, unknown>;
    const quarantined = deps.rugPull.isQuarantined(serverName, toolName);
    findings = scanRequest(serverName, toolName, args, policy);
    const verdict = deps.policyEngine.evaluate(serverName, toolName, findings, quarantined);
    ruleMatched = verdict.ruleMatched;
    const severity = maxSeverity(findings, verdict.action === 'block' ? 'critical' : 'low');

    if (verdict.action === 'block') {
      const ev = deps.audit.appendEvent({
        serverName,
        method,
        toolName,
        direction: 'request',
        decision: 'block',
        severity,
        latencyMs: Date.now() - startedAt,
        findings,
        requestPreview: args,
        responsePreview: { blocked: true, reason: verdict.reason },
        ruleMatched,
      });
      deps.onEvent(ev);
      sendJson(res, 200, {
        jsonrpc: '2.0',
        id,
        result: { isError: true, content: [{ type: 'text', text: `[Tripwire Blocked] ${verdict.reason}` }] },
      });
      return;
    }

    if (verdict.action === 'ask') {
      const resolution = await deps.createBreakpoint({
        serverName,
        method,
        toolName,
        args,
        findings,
        severity,
        reason: verdict.reason,
        ruleMatched,
      });
      if (resolution.action === 'block') {
        const ev = deps.audit.appendEvent({
          serverName,
          method,
          toolName,
          direction: 'request',
          decision: 'block',
          severity,
          latencyMs: Date.now() - startedAt,
          findings,
          requestPreview: args,
          responsePreview: { blocked: true, reason: resolution.reason ?? verdict.reason },
          ruleMatched: 'human:block',
        });
        deps.onEvent(ev);
        sendJson(res, 200, {
          jsonrpc: '2.0',
          id,
          result: { isError: true, content: [{ type: 'text', text: `[Tripwire Blocked] ${resolution.reason ?? verdict.reason}` }] },
        });
        return;
      }
      if (resolution.action === 'mock_response') {
        const mockResult = resolution.mockResponse ?? { content: [{ type: 'text', text: 'Mocked by Tripwire' }] };
        const ev = deps.audit.appendEvent({
          serverName,
          method,
          toolName,
          direction: 'request',
          decision: 'mock',
          severity,
          latencyMs: Date.now() - startedAt,
          findings,
          requestPreview: args,
          responsePreview: mockResult,
          ruleMatched: 'human:mock_response',
        });
        deps.onEvent(ev);
        sendJson(res, 200, { jsonrpc: '2.0', id, result: mockResult });
        return;
      }
      if (resolution.action === 'edit_args' && resolution.editedArgs) {
        decision = 'edited';
        ruleMatched = 'human:edit_args';
        outboundBody = {
          ...msg,
          params:
            method === 'tools/call'
              ? { ...params, arguments: resolution.editedArgs }
              : { ...params, ...resolution.editedArgs },
        };
      }
    }
  }

  try {
    const upstreamRes = await fetch(upstreamUrl, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        accept: 'application/json, text/event-stream',
      },
      body: JSON.stringify(outboundBody),
    });

    const contentType = upstreamRes.headers.get('content-type') || 'application/json';
    const text = await upstreamRes.text();

    if (contentType.includes('application/json')) {
      const json = JSON.parse(text) as Record<string, unknown>;
      if (method === 'tools/list' && json.result && Array.isArray((json.result as Record<string, unknown>).tools)) {
        const resultObj = json.result as Record<string, unknown>;
        const evaluation = deps.rugPull.evaluateToolsList(
          serverName,
          resultObj.tools as McpToolDefinition[],
          policy.autoQuarantineRugPulls
        );
        if (evaluation.alerts.length > 0) {
          deps.onRugPull(evaluation.alerts);
        }
        resultObj.tools = evaluation.allowedTools;
      }

      let secretsRedacted = 0;
      let secretTypes: string[] = [];
      let responseFindings: ThreatFinding[] = [];
      if (json.result && (method === 'tools/call' || method === 'resources/read')) {
        responseFindings = scanResponse(serverName, toolName, json.result, policy);
        if (policy.dlpRedaction) {
          const r = redactPayload(json.result);
          if (r.count > 0) {
            json.result = r.redacted;
            secretsRedacted = r.count;
            secretTypes = r.types;
            if (decision === 'allow') decision = 'redact';
          }
        }
      }

      const ev = deps.audit.appendEvent({
        serverName,
        method,
        toolName,
        direction: 'response',
        decision,
        severity: maxSeverity([...findings, ...responseFindings], 'low'),
        latencyMs: Date.now() - startedAt,
        findings: [...findings, ...responseFindings],
        requestPreview: params,
        responsePreview: json.result ?? json.error ?? null,
        secretsRedacted,
        secretTypes,
        ruleMatched,
      });
      deps.onEvent(ev);
      sendJson(res, upstreamRes.status, json);
      return;
    }

    res.writeHead(upstreamRes.status, { 'content-type': contentType });
    res.end(text);
  } catch (err) {
    sendJson(res, 502, {
      jsonrpc: '2.0',
      id,
      error: { code: -32000, message: `Tripwire upstream error: ${(err as Error).message}` },
    });
  }
}
