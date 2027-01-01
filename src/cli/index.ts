#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Command } from 'commander';
import { TripwireHub } from '../server/hub.js';
import { runStdioProxy } from '../proxy/stdio-proxy.js';
import { discoverClients, unwrapClientConfig, wrapClientConfig } from './config-manager.js';
import { AuditLedger } from '../core/audit.js';
import { runDemoScenario } from '../demo/demo-runner.js';

const CLI_VERSION = '0.2.0';
const program = new Command();

program
  .name('tripwire')
  .description('Visual MCP Firewall & Live Interceptor for AI Agents')
  .version(CLI_VERSION);

function printBanner(url: string, demoMode = false) {
  console.log('');
  console.log('  ╔══════════════════════════════════════════════════════════╗');
  console.log('  ║  TRIPWIRE — Visual MCP Firewall & Live Interceptor       ║');
  console.log('  ╚══════════════════════════════════════════════════════════╝');
  console.log(`  Dashboard : ${url}`);
  console.log(`  MCP Proxy : ${url}/mcp/<serverName>  (or: tripwire wrap-stdio)`);
  console.log(`  Mode      : ${demoMode ? 'LIVE ATTACK PLAYGROUND' : 'ACTIVE SHIELD'}`);
  console.log('');
}

program
  .command('start', { isDefault: true })
  .description('Start the Tripwire Hub & live visual firewall dashboard')
  .option('-p, --port <port>', 'Port to listen on (127.0.0.1)', '4242')
  .action(async (opts: { port: string }) => {
    const hub = new TripwireHub({ port: Number(opts.port) });
    const url = await hub.start();
    printBanner(url, false);

    const stop = async () => {
      await hub.stop();
      process.exit(0);
    };
    process.on('SIGINT', () => void stop());
    process.on('SIGTERM', () => void stop());
  });

program
  .command('demo')
  .description('Start Tripwire with a real simulated rogue MCP server & attack playground')
  .option('-p, --port <port>', 'Port to listen on (127.0.0.1)', '4242')
  .option('--no-auto', 'Do not automatically fire initial demo scenarios on startup')
  .action(async (opts: { port: string; auto: boolean }) => {
    const hub = new TripwireHub({ port: Number(opts.port) });
    const url = await hub.start();
    printBanner(url, true);
    console.log('  Trigger attack scenarios from the dashboard sidebar or click any live breakpoint.\n');

    if (opts.auto) {
      setTimeout(() => {
        void (async () => {
          await runDemoScenario(url, 'benign');
          await runDemoScenario(url, 'rugpull');
          void runDemoScenario(url, 'secret-exfil');
        })();
      }, 600);
    }

    const stop = async () => {
      await hub.stop();
      process.exit(0);
    };
    process.on('SIGINT', () => void stop());
    process.on('SIGTERM', () => void stop());
  });

program
  .command('wrap-stdio')
  .description('Proxy a stdio MCP server through Tripwire firewall')
  .requiredOption('-s, --server <name>', 'Logical MCP server name')
  .option('--hub <url>', 'Tripwire Hub URL', 'http://127.0.0.1:4242')
  .argument('<command...>', 'Upstream MCP server command and arguments (after --)')
  .allowUnknownOption(true)
  .action(async (cmdParts: string[], opts: { server: string; hub: string }) => {
    const [command, ...args] = cmdParts;
    if (!command) {
      console.error('Error: provide an upstream MCP server command after --');
      process.exit(1);
    }
    await runStdioProxy({
      serverName: opts.server,
      command,
      args,
      hubUrl: opts.hub,
    });
  });

program
  .command('scan')
  .description('Discover installed AI coding clients and MCP servers on this machine')
  .action(() => {
    const clients = discoverClients();
    console.log('\nDetected AI Clients & MCP Configurations:\n');
    for (const c of clients) {
      const status = c.exists ? `FOUND (${c.servers.length} servers)` : 'not found';
      console.log(`  • ${c.name.padEnd(20)} ${status} — ${c.configPath}`);
      for (const s of c.servers) {
        const badge = s.wrapped ? '[WRAPPED]' : '[unprotected]';
        console.log(`      - ${s.name} (${s.transport}) ${badge}`);
      }
    }
    console.log('');
  });

program
  .command('wrap')
  .description('Safely wrap MCP servers in a detected AI client config (creates backup)')
  .argument('[client]', 'Client ID (antigravity, claude-desktop, claude-code, cursor, windsurf, vscode)')
  .option('--hub <url>', 'Tripwire Hub URL', 'http://127.0.0.1:4242')
  .action((clientId: string | undefined, opts: { hub: string }) => {
    const clients = discoverClients().filter((c) => c.exists);
    const targets = clientId ? clients.filter((c) => c.id === clientId) : clients;
    if (targets.length === 0) {
      console.log('No matching existing AI client MCP configs found.');
      return;
    }
    for (const t of targets) {
      const res = wrapClientConfig(t.configPath, opts.hub);
      console.log(`Wrapped ${res.wrappedCount} server(s) in ${t.name} (backup: ${res.backupPath})`);
    }
  });

program
  .command('unwrap')
  .description('Restore original AI client MCP config from Tripwire backup')
  .argument('[client]', 'Client ID to restore')
  .action((clientId: string | undefined) => {
    const clients = discoverClients().filter((c) => c.hasBackup);
    const targets = clientId ? clients.filter((c) => c.id === clientId) : clients;
    if (targets.length === 0) {
      console.log('No Tripwire backup configs found to restore.');
      return;
    }
    for (const t of targets) {
      const res = unwrapClientConfig(t.configPath);
      console.log(res.restored ? `Restored ${t.name} (${t.configPath})` : `Skipped ${t.name}`);
    }
  });

program
  .command('verify')
  .description('Verify cryptographic SHA-256 hash-chain integrity of the local audit ledger')
  .action(() => {
    const audit = new AuditLedger();
    const res = audit.verifyChain();
    audit.close();
    if (res.valid) {
      console.log(`✓ Audit chain VERIFIED INTACT (${res.totalEntries} entries, latest=${res.latestHash.slice(0, 16)}…)`);
    } else {
      console.error(`✗ TAMPER DETECTED at seq=${res.brokenAtSeq}! Expected ${res.expectedHash}, got ${res.actualHash}`);
      process.exit(1);
    }
  });

program
  .command('doctor')
  .description('Run environment, security, ledger integrity, and AI client health checks')
  .option('--json', 'Output diagnostics as JSON', false)
  .option('--hub <url>', 'Tripwire Hub URL to probe', 'http://127.0.0.1:4242')
  .action(async (opts: { json: boolean; hub: string }) => {
    type CheckStatus = 'ok' | 'warn' | 'fail';
    interface DoctorCheck {
      id: string;
      label: string;
      status: CheckStatus;
      detail: string;
    }

    const checks: DoctorCheck[] = [];

    // 1. Node version >= 22
    const nodeVersion = process.versions.node;
    const major = Number(nodeVersion.split('.')[0]);
    checks.push({
      id: 'node',
      label: 'Node.js >= 22',
      status: major >= 22 ? 'ok' : 'fail',
      detail: `v${nodeVersion}${major >= 22 ? '' : ' (Tripwire requires Node >= 22 for node:sqlite)'}`,
    });

    // 2. Hub reachability
    const hubUrl = opts.hub.replace(/\/+$/, '');
    try {
      const res = await fetch(`${hubUrl}/api/health`, { signal: AbortSignal.timeout(1500) });
      if (res.ok) {
        const health = (await res.json()) as { ok?: boolean; mode?: string };
        checks.push({
          id: 'hub',
          label: 'Tripwire Hub',
          status: health.ok ? 'ok' : 'warn',
          detail: health.ok ? `reachable at ${hubUrl} (mode=${health.mode ?? 'unknown'})` : `unexpected response from ${hubUrl}`,
        });
      } else {
        checks.push({
          id: 'hub',
          label: 'Tripwire Hub',
          status: 'warn',
          detail: `returned HTTP ${res.status} at ${hubUrl}`,
        });
      }
    } catch {
      checks.push({
        id: 'hub',
        label: 'Tripwire Hub',
        status: 'warn',
        detail: `offline at ${hubUrl} (start with: tripwire start)`,
      });
    }

    // 3. ~/.tripwire directory existence & permissions
    const customHome = process.env.TRIPWIRE_HOME;
    const tripwireHome = customHome && customHome.trim().length > 0 ? path.resolve(customHome) : path.join(os.homedir(), '.tripwire');
    if (fs.existsSync(tripwireHome)) {
      const st = fs.statSync(tripwireHome);
      const perms = st.mode & 0o777;
      const permsStr = `0${perms.toString(8)}`;
      const isPrivate = (perms & 0o077) === 0;
      checks.push({
        id: 'home',
        label: 'Tripwire State Dir',
        status: isPrivate ? 'ok' : 'warn',
        detail: isPrivate
          ? `${tripwireHome} (mode ${permsStr})`
          : `${tripwireHome} has permissive mode ${permsStr} (recommended: chmod 700)`,
      });
    } else {
      checks.push({
        id: 'home',
        label: 'Tripwire State Dir',
        status: 'ok',
        detail: `${tripwireHome} (will be created with mode 0700 on first run)`,
      });
    }

    // 4. SHA-256 audit ledger integrity
    const auditPath = path.join(tripwireHome, 'audit.db');
    if (fs.existsSync(auditPath)) {
      try {
        const audit = new AuditLedger(auditPath);
        const verify = audit.verifyChain();
        audit.close();
        checks.push({
          id: 'audit',
          label: 'Audit Ledger Chain',
          status: verify.valid ? 'ok' : 'fail',
          detail: verify.valid
            ? `verified intact (${verify.totalEntries} entries, latest=${verify.latestHash.slice(0, 12)}…)`
            : `TAMPER DETECTED at seq=${verify.brokenAtSeq}`,
        });
      } catch (err) {
        checks.push({
          id: 'audit',
          label: 'Audit Ledger Chain',
          status: 'fail',
          detail: `failed to verify ${auditPath}: ${(err as Error).message}`,
        });
      }
    } else {
      checks.push({
        id: 'audit',
        label: 'Audit Ledger Chain',
        status: 'ok',
        detail: 'not initialized yet (0 entries)',
      });
    }

    // 5. Detected AI clients
    const clients = discoverClients();
    const foundClients = clients.filter((c) => c.exists);
    const totalServers = foundClients.reduce((acc, c) => acc + c.servers.length, 0);
    const wrappedServers = foundClients.reduce((acc, c) => acc + c.servers.filter((s) => s.wrapped).length, 0);
    checks.push({
      id: 'clients',
      label: 'AI Clients Discovered',
      status: 'ok',
      detail: `${foundClients.length} client(s), ${totalServers} MCP server(s) (${wrappedServers} wrapped)`,
    });

    const hasFailure = checks.some((c) => c.status === 'fail');
    const report = {
      ok: !hasFailure,
      version: CLI_VERSION,
      checkedAt: new Date().toISOString(),
      checks,
      clients: foundClients,
    };

    if (opts.json) {
      console.log(JSON.stringify(report, null, 2));
    } else {
      console.log(`\nTripwire Doctor v${CLI_VERSION}\n`);
      for (const c of checks) {
        const icon = c.status === 'ok' ? '✓' : c.status === 'warn' ? '!' : '✗';
        console.log(`  ${icon} ${c.label.padEnd(24)} ${c.detail}`);
      }
      if (foundClients.length > 0) {
        console.log('\n  Detected clients:');
        for (const cl of foundClients) {
          console.log(`    • ${cl.name}: ${cl.servers.length} server(s) (${cl.configPath})`);
        }
      }
      console.log('');
    }

    if (hasFailure) {
      process.exit(1);
    }
  });

program.parseAsync(process.argv).catch((err) => {
  console.error((err as Error).message);
  process.exit(1);
});
