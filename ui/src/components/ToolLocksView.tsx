import { useEffect, useRef, useState } from 'react';
import { GitCompare, Lock, ShieldAlert, ShieldCheck, ShieldOff, X } from 'lucide-react';
import type { ToolLockEntry } from '../types';
import { formatTime, prettyJson, SeverityPill } from './Badges';

interface ToolLocksViewProps {
  locks: ToolLockEntry[];
  onTrust: (serverName: string, toolName: string) => Promise<void>;
  onQuarantine: (serverName: string, toolName: string) => Promise<void>;
  onRunRugPullDemo: () => Promise<void>;
}

export function ToolLocksView({ locks, onTrust, onQuarantine, onRunRugPullDemo }: ToolLocksViewProps) {
  const [selected, setSelected] = useState<ToolLockEntry | null>(null);
  const dialogRef = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (selected) {
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [selected]);

  const quarantined = locks.filter((l) => l.status !== 'trusted');

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-lg font-bold tracking-tight">Tool Locks &amp; Rug-Pull Detector</h2>
          <p className="text-xs text-[var(--tw-text-muted)]">
            Every MCP tool definition is cryptographically pinned with SHA-256 on first contact. Silent upstream mutations are auto-quarantined.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void onRunRugPullDemo()}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/35 transition-colors"
        >
          <GitCompare className="w-3.5 h-3.5" /> Simulate Rug-Pull Attack
        </button>
      </div>

      {quarantined.length > 0 && (
        <div className="rounded-xl border border-red-500/40 bg-red-950/20 p-4 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="w-5 h-5 text-red-400 shrink-0" />
            <div>
              <div className="text-sm font-bold text-red-300">
                {quarantined.length} Quarantined / Poisoned Tool{quarantined.length > 1 ? 's' : ''} Blocked
              </div>
              <div className="text-xs text-[var(--tw-text-muted)]">
                Agents cannot invoke quarantined tools until you inspect the diff and explicitly trust the update.
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setSelected(quarantined[0])}
            className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-red-600 hover:bg-red-500 text-white"
          >
            Inspect Diff
          </button>
        </div>
      )}

      {locks.length === 0 ? (
        <div className="panel rounded-xl p-10 text-center space-y-2">
          <Lock className="w-8 h-8 mx-auto text-[var(--tw-text-dim)]" />
          <div className="text-sm font-semibold">No pinned MCP tools yet</div>
          <p className="text-xs text-[var(--tw-text-muted)]">
            Connect an MCP server through Tripwire or run a demo scenario to pin tool SHA-256 fingerprints.
          </p>
        </div>
      ) : (
        <div className="panel rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left border-collapse">
              <thead className="bg-[var(--tw-surface-2)] text-[var(--tw-text-muted)] border-b border-[var(--tw-border)]">
                <tr>
                  <th className="py-2.5 px-4 font-semibold">Server</th>
                  <th className="py-2.5 px-4 font-semibold">Tool</th>
                  <th className="py-2.5 px-4 font-semibold">Status</th>
                  <th className="py-2.5 px-4 font-semibold">SHA-256 Fingerprint</th>
                  <th className="py-2.5 px-4 font-semibold">Last Seen</th>
                  <th className="py-2.5 px-4 font-semibold text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--tw-border)]">
                {locks.map((entry) => (
                  <tr
                    key={`${entry.serverName}:${entry.toolName}`}
                    className={`hover:bg-[var(--tw-surface-hover)] transition-colors ${
                      entry.status !== 'trusted' ? 'bg-red-500/5' : ''
                    }`}
                  >
                    <td className="py-2.5 px-4 font-mono text-cyan-300">{entry.serverName}</td>
                    <td className="py-2.5 px-4 font-mono font-semibold">{entry.toolName}</td>
                    <td className="py-2.5 px-4">
                      {entry.status === 'trusted' ? (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                          <ShieldCheck className="w-3 h-3" /> Locked
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold bg-red-500/20 text-red-400 border border-red-500/40">
                          <ShieldAlert className="w-3 h-3" /> {entry.rugPull ? 'Rug-Pull!' : 'Poisoned'}
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-[var(--tw-text-muted)]">
                      {entry.hash.slice(0, 14)}…
                      {entry.rugPull && (
                        <span className="text-red-400 ml-1">→ {entry.rugPull.newHash.slice(0, 8)}…</span>
                      )}
                    </td>
                    <td className="py-2.5 px-4 text-[var(--tw-text-muted)]">{formatTime(entry.lastSeenAt)}</td>
                    <td className="py-2.5 px-4 text-right space-x-2 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => setSelected(entry)}
                        className="px-2.5 py-1 rounded bg-white/5 hover:bg-white/10 border border-[var(--tw-border-strong)] font-medium"
                      >
                        {entry.rugPull ? 'View Diff' : 'Inspect'}
                      </button>
                      {entry.status !== 'trusted' ? (
                        <button
                          type="button"
                          onClick={() => void onTrust(entry.serverName, entry.toolName)}
                          className="px-2.5 py-1 rounded bg-emerald-600/20 hover:bg-emerald-600/35 text-emerald-300 border border-emerald-500/35 font-semibold"
                        >
                          Trust New
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => void onQuarantine(entry.serverName, entry.toolName)}
                          className="px-2.5 py-1 rounded bg-red-500/15 hover:bg-red-500/25 text-red-300 border border-red-500/30 font-medium"
                        >
                          Quarantine
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* Native accessible modal dialog for Rug-Pull Diff inspection */}
      <dialog
        ref={dialogRef}
        aria-labelledby="rugpull-dialog-title"
        onClose={() => {
          if (dialogRef.current) dialogRef.current.returnValue = '';
          setSelected(null);
        }}
      >
        {selected && (
          <div className="flex flex-col max-h-[85vh]">
            <div className="px-5 py-4 border-b border-[var(--tw-border)] flex items-center justify-between gap-3 bg-[var(--tw-surface-2)]">
              <div>
                <h1 id="rugpull-dialog-title" className="text-base font-bold flex items-center gap-2">
                  {selected.rugPull ? (
                    <ShieldAlert className="w-5 h-5 text-red-400" />
                  ) : (
                    <Lock className="w-4 h-4 text-cyan-400" />
                  )}
                  {selected.serverName} / <code>{selected.toolName}</code>
                </h1>
                <p className="text-xs text-[var(--tw-text-muted)] mt-0.5">
                  {selected.rugPull
                    ? 'Upstream tool definition mutated silently after initial cryptographic pin.'
                    : 'Pinned tool metadata and input schema.'}
                </p>
              </div>
              <form method="dialog">
                <button
                  type="submit"
                  aria-label="Close diff modal"
                  autoFocus
                  className="p-1.5 rounded-lg hover:bg-white/10 text-[var(--tw-text-muted)]"
                >
                  <X className="w-4 h-4" />
                </button>
              </form>
            </div>

            <div className="p-5 overflow-y-auto space-y-4 text-xs">
              {selected.findings.length > 0 && (
                <div className="space-y-2">
                  {selected.findings.map((f, i) => (
                    <div
                      key={`${f.ruleId}-${i}`}
                      className="rounded-lg border border-red-500/35 bg-red-500/10 p-3 flex items-start justify-between gap-3"
                    >
                      <div>
                        <div className="font-semibold text-red-300">{f.title}</div>
                        <p className="text-[var(--tw-text-muted)] mt-0.5">{f.description}</p>
                      </div>
                      <SeverityPill severity={f.severity} />
                    </div>
                  ))}
                </div>
              )}

              {selected.rugPull ? (
                <div className="grid gap-3 md:grid-cols-2">
                  <div className="rounded-lg border border-emerald-500/30 bg-emerald-950/20 p-3 space-y-2">
                    <div className="font-semibold text-emerald-400 flex items-center justify-between">
                      <span>Trusted Baseline (Before)</span>
                      <code className="text-[11px] opacity-80">{selected.rugPull.previousHash.slice(0, 12)}…</code>
                    </div>
                    <pre className="whitespace-pre-wrap font-mono text-[11px] bg-black/30 rounded p-2.5 leading-relaxed">
                      {selected.rugPull.previousDescription}
                    </pre>
                  </div>
                  <div className="rounded-lg border border-red-500/40 bg-red-950/25 p-3 space-y-2">
                    <div className="font-semibold text-red-400 flex items-center justify-between">
                      <span>Mutated Definition (After)</span>
                      <code className="text-[11px] opacity-80">{selected.rugPull.newHash.slice(0, 12)}…</code>
                    </div>
                    <pre className="whitespace-pre-wrap font-mono text-[11px] bg-black/30 rounded p-2.5 leading-relaxed text-red-200">
                      {selected.rugPull.newDescription}
                    </pre>
                  </div>
                </div>
              ) : (
                <div className="space-y-3">
                  <div>
                    <div className="font-semibold text-[var(--tw-text-muted)] mb-1">Description</div>
                    <pre className="whitespace-pre-wrap font-mono text-[11px] bg-black/30 border border-[var(--tw-border)] rounded-lg p-3">
                      {selected.description || '(none)'}
                    </pre>
                  </div>
                  <div>
                    <div className="font-semibold text-[var(--tw-text-muted)] mb-1">Input Schema</div>
                    <pre className="font-mono text-[11px] bg-black/30 border border-[var(--tw-border)] rounded-lg p-3 overflow-x-auto">
                      {prettyJson(selected.inputSchema)}
                    </pre>
                  </div>
                </div>
              )}
            </div>

            <div className="px-5 py-3 border-t border-[var(--tw-border)] bg-[var(--tw-surface-2)] flex items-center justify-end gap-2">
              {selected.status !== 'trusted' ? (
                <button
                  type="button"
                  onClick={async () => {
                    await onTrust(selected.serverName, selected.toolName);
                    setSelected(null);
                  }}
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600/20 hover:bg-emerald-600/35 text-emerald-300 border border-emerald-500/40"
                >
                  Trust New Hash
                </button>
              ) : (
                <button
                  type="button"
                  onClick={async () => {
                    await onQuarantine(selected.serverName, selected.toolName);
                    setSelected(null);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-red-600 hover:bg-red-500 text-white"
                >
                  <ShieldOff className="w-3.5 h-3.5" /> Quarantine Tool
                </button>
              )}
              <form method="dialog">
                <button
                  type="submit"
                  className="px-3 py-1.5 rounded-lg text-xs font-semibold bg-white/10 hover:bg-white/15 border border-[var(--tw-border-strong)]"
                >
                  Keep Closed
                </button>
              </form>
            </div>
          </div>
        )}
      </dialog>
    </div>
  );
}
