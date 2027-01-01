import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import type { DiscoveredClient } from '../core/types.js';

interface ClientDef {
  id: string;
  name: string;
  paths: () => string[];
}

function getClientDefs(): ClientDef[] {
  const home = os.homedir();
  const platform = os.platform();

  return [
    {
      id: 'antigravity',
      name: 'Google Antigravity',
      paths: () => [path.join(home, '.gemini', 'antigravity', 'mcp_config.json')],
    },
    {
      id: 'claude-desktop',
      name: 'Claude Desktop',
      paths: () => {
        if (platform === 'darwin') {
          return [path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json')];
        }
        if (platform === 'win32') {
          return [path.join(process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming'), 'Claude', 'claude_desktop_config.json')];
        }
        return [path.join(home, '.config', 'Claude', 'claude_desktop_config.json')];
      },
    },
    {
      id: 'claude-code',
      name: 'Claude Code',
      paths: () => [path.join(home, '.claude.json')],
    },
    {
      id: 'cursor',
      name: 'Cursor',
      paths: () => [path.join(home, '.cursor', 'mcp.json')],
    },
    {
      id: 'windsurf',
      name: 'Windsurf',
      paths: () => [path.join(home, '.codeium', 'windsurf', 'mcp_config.json')],
    },
    {
      id: 'vscode',
      name: 'VS Code',
      paths: () => {
        if (platform === 'darwin') {
          return [path.join(home, 'Library', 'Application Support', 'Code', 'User', 'mcp.json')];
        }
        if (platform === 'win32') {
          return [path.join(process.env.APPDATA ?? path.join(home, 'AppData', 'Roaming'), 'Code', 'User', 'mcp.json')];
        }
        return [path.join(home, '.config', 'Code', 'User', 'mcp.json')];
      },
    },
  ];
}

function isWrappedEntry(entry: Record<string, unknown>): boolean {
  const args = Array.isArray(entry.args) ? entry.args.map(String) : [];
  if (args.includes('wrap-stdio')) return true;
  if (typeof entry.url === 'string' && /\/mcp\//.test(entry.url) && /127\.0\.0\.1|localhost/.test(entry.url)) {
    return true;
  }
  return false;
}

export function discoverClients(): DiscoveredClient[] {
  const results: DiscoveredClient[] = [];

  for (const def of getClientDefs()) {
    const candidates = def.paths();
    const existing = candidates.find((p) => fs.existsSync(p));
    const configPath = existing ?? candidates[0];
    const backupPath = `${configPath}.tripwire-backup.json`;
    const servers: DiscoveredClient['servers'] = [];

    if (existing) {
      try {
        const parsed = JSON.parse(fs.readFileSync(existing, 'utf8')) as Record<string, unknown>;
        const container = (parsed.mcpServers ?? parsed.servers ?? {}) as Record<string, Record<string, unknown>>;
        for (const [name, entry] of Object.entries(container)) {
          if (!entry || typeof entry !== 'object') continue;
          const isHttp = typeof entry.url === 'string' && !entry.command;
          servers.push({
            name,
            transport: isHttp ? 'http' : 'stdio',
            command: typeof entry.command === 'string' ? entry.command : undefined,
            url: typeof entry.url === 'string' ? entry.url : undefined,
            wrapped: isWrappedEntry(entry),
          });
        }
      } catch {
        // leave empty if unparseable
      }
    }

    results.push({
      id: def.id,
      name: def.name,
      configPath,
      exists: Boolean(existing),
      hasBackup: fs.existsSync(backupPath),
      servers,
    });
  }

  return results;
}

export function wrapClientConfig(
  configPath: string,
  hubUrl = 'http://127.0.0.1:4242',
  tripwireBin = 'tripwire'
): { wrappedCount: number; backupPath: string } {
  if (!fs.existsSync(configPath)) {
    throw new Error(`Config file not found: ${configPath}`);
  }
  const raw = fs.readFileSync(configPath, 'utf8');
  const parsed = JSON.parse(raw) as Record<string, unknown>;
  const key = parsed.mcpServers ? 'mcpServers' : parsed.servers ? 'servers' : 'mcpServers';
  const servers = (parsed[key] ?? {}) as Record<string, Record<string, unknown>>;
  const backupPath = `${configPath}.tripwire-backup.json`;

  if (!fs.existsSync(backupPath)) {
    fs.writeFileSync(backupPath, raw, 'utf8');
  }

  let wrappedCount = 0;
  for (const [name, entry] of Object.entries(servers)) {
    if (!entry || typeof entry !== 'object' || isWrappedEntry(entry)) continue;
    if (typeof entry.command === 'string') {
      const origArgs = Array.isArray(entry.args) ? entry.args.map(String) : [];
      servers[name] = {
        ...entry,
        command: tripwireBin,
        args: ['wrap-stdio', '--server', name, '--hub', hubUrl, '--', entry.command, ...origArgs],
      };
      wrappedCount += 1;
    }
  }

  parsed[key] = servers;
  fs.writeFileSync(configPath, `${JSON.stringify(parsed, null, 2)}\n`, 'utf8');
  return { wrappedCount, backupPath };
}

export function unwrapClientConfig(configPath: string): { restored: boolean } {
  const backupPath = `${configPath}.tripwire-backup.json`;
  if (!fs.existsSync(backupPath)) {
    return { restored: false };
  }
  const backup = fs.readFileSync(backupPath, 'utf8');
  fs.writeFileSync(configPath, backup, 'utf8');
  fs.unlinkSync(backupPath);
  return { restored: true };
}
