import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';

export function getTripwireHome(): string {
  const custom = process.env.TRIPWIRE_HOME;
  const dir = custom && custom.trim().length > 0 ? path.resolve(custom) : path.join(os.homedir(), '.tripwire');
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  return dir;
}

export function getPolicyPath(): string {
  return path.join(getTripwireHome(), 'policy.json');
}

export function getLocksPath(): string {
  return path.join(getTripwireHome(), 'tool-locks.json');
}

export function getAuditDbPath(): string {
  return path.join(getTripwireHome(), 'audit.db');
}

export function writeFileAtomic(filePath: string, content: string): void {
  const dir = path.dirname(filePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  }
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, content, { encoding: 'utf8', mode: 0o600 });
  fs.renameSync(tmp, filePath);
}
