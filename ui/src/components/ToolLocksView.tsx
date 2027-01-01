import { useEffect, useMemo, useRef, useState } from 'react';
import { GitCompare, Lock, ShieldAlert, ShieldCheck, ShieldOff, X } from 'lucide-react';
import type { ToolLockEntry } from '../types';
import { formatTime, prettyJson, SeverityPill, shortHash } from './Badges';

interface ToolLocksViewProps {
  locks: ToolLockEntry[];
  onTrust: (serverName: string, toolName: string) => Promise<void>;
  onQuarantine: (serverName: string, toolName: string) => Promise<void>;
  onRunRugPullDemo: () => Promise<void>;
}

interface DiffLine {
  type: 'ctx' | 'add' | 'del';
  text: string;
  oldNum?: number;
  newNum?: number;
}

/**
 * Computes a deterministic line-level LCS diff between baseline and mutated text.
 * Falls back cleanly to a remove-all / add-all block for very large inputs.
 */
function computeLineDiff(before: string, after: string): DiffLine[] {
  const a = before.replace(/\r\n/g, '\n').split('\n');
  const b = after.replace(/\r\n/g, '\n').split('\n');

  if (a.length * b.length > 40_000) {
    return [
      ...a.map((text, idx): DiffLine => ({ type: 'del', text, oldNum: idx + 1 })),
      ...b.map((text, idx): DiffLine => ({ type: 'add', text, newNum: idx + 1 })),
    ];
  }

  const m = a.length;
  const n = b.length;
  const dp: number[][] = Array.from({ length: m + 1 }, () => new Array<number>(n + 1).fill(0));

  for (let i = m - 1; i >= 0; i -= 1) {
    for (let j = n - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = Math.max(dp[i + 1][j], dp[i][j + 1]);
      }
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < m && j < n) {
    if (a[i] === b[j]) {
      out.push({ type: 'ctx', text: a[i], oldNum: i + 1, newNum: j + 1 });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ type: 'del', text: a[i], oldNum: i + 1 });
      i += 1;
    } else {
      out.push({ type: 'add', text: b[j], newNum: j + 1 });
      j += 1;
    }
  }
  while (i < m) {
    out.push({ type: 'del', text: a[i], oldNum: i + 1 });
    i += 1;
  }
  while (j < n) {
    out.push({ type: 'add', text: b[j], newNum: j + 1 });
    j += 1;
  }
  return out;
}

function UnifiedDiffBlock({ lines, title }: { lines: DiffLine[]; title?: string }) {
  const added = lines.filter((l) => l.type === 'add').length;
  const removed = lines.filter((l) => l.type === 'del').length;

  return (
    <div className="rounded-xl border border-[var(--tw-border-strong)] overflow-hidden bg-[var(--tw-code-bg)]">
      {title && (
        <div className="px-3 py-2 border-b border-[var(--tw-border)] bg-[var(--tw-surface-2)] flex items-center justify-between gap-2 text-[11px]">
          <span className="font-semibold text-[var(--tw-text)]">{title}</span>
          <span className="font-mono tabular-nums flex items-center gap-2">
            <span className="text-[var(--tw-crimson-text)] font-semibold">+{added} added</span>
            <span className="text-[var(--tw-emerald-text)] font-semibold">-{removed} baseline</span>
          </span>
        </div>
      )}
      <div className="overflow-y-auto max-h-80">
        <div className="w-full font-mono text-[11px] leading-relaxed">
          {lines.map((line, idx) => (
            <div
              key={idx}
              className={`flex items-start px-2.5 py-1 ${
                line.type === 'add'
                  ? 'diff-line-add'
                  : line.type === 'del'
                  ? 'diff-line-del'
                  : 'diff-line-ctx'
              }`}
            >
              <span className="w-6 shrink-0 text-right pr-2 opacity-50 select-none tabular-nums">
                {line.oldNum ?? ''}
              </span>
              <span className="w-6 shrink-0 text-right pr-2 opacity-50 select-none tabular-nums">
                {line.newNum ?? ''}
              </span>
              <span className="w-4 shrink-0 font-bold select-none">
                {line.type === 'add' ? '+' : line.type === 'del' ? '-' : ' '}
              </span>
              <span className="flex-1 min-w-0 pr-2 whitespace-pre-wrap break-words">{line.text || ' '}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

export function ToolLocksView({ locks, onTrust, onQuarantine, onRunRugPullDemo }: ToolLocksViewProps) {
  const [selected, setSelected] = useState<ToolLockEntry | null>(null);
  const [diffMode, setDiffMode] = useState<'unified' | 'side-by-side'>('unified');
  const [busyKey, setBusyKey] = useState<string | null>(null);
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

  // Light-dismiss fallback for browsers without native dialog closedby support
  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog || 'closedBy' in HTMLDialogElement.prototype) return;

    let pressedOutside = false;
    const isOutside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    const onDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e) && dialog.open) {
        dialog.close();
      }
    };
    dialog.addEventListener('pointerdown', onDown);
    dialog.addEventListener('pointerup', onUp);
    return () => {
      dialog.removeEventListener('pointerdown', onDown);
      dialog.removeEventListener('pointerup', onUp);
    };
  }, []);

  const descDiff = useMemo(() => {
    if (!selected?.rugPull) return [];
    return computeLineDiff(selected.rugPull.previousDescription, selected.rugPull.newDescription);
  }, [selected]);

  const schemaDiff = useMemo(() => {
    if (!selected?.rugPull) return [];
    const prev = prettyJson(selected.rugPull.previousSchema);
    const next = prettyJson(selected.rugPull.newSchema);
    if (prev === next) return [];
    return computeLineDiff(prev, next);
  }, [selected]);

  const quarantined = locks.filter((l) => l.status !== 'trusted');

  const handleTrust = async (serverName: string, toolName: string) => {
    const key = `${serverName}:${toolName}`;
    setBusyKey(key);
    try {
      await onTrust(serverName, toolName);
      setSelected(null);
    } finally {
      setBusyKey(null);
    }
  };

  const handleQuarantine = async (serverName: string, toolName: string) => {
    const key = `${serverName}:${toolName}`;
    setBusyKey(key);
    try {
      await onQuarantine(serverName, toolName);
      setSelected(null);
    } finally {
      setBusyKey(null);
    }
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold tracking-tight">Tool Locks &amp; Rug-Pull Detector</h1>
          <p className="text-xs text-[var(--tw-text-muted)] mt-0.5">
            Every MCP tool definition is cryptographically pinned with SHA-256 on first contact. Silent upstream mutations are auto-quarantined.
          </p>
        </div>
        <button
          type="button"
          onClick={() => void onRunRugPullDemo()}
          className="tw-btn tw-badge-crimson inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold border hover:brightness-110"
        >
          <GitCompare className="w-3.5 h-3.5" /> Simulate Rug-Pull Attack
        </button>
      </div>

      {quarantined.length > 0 && (
        <div
          className="glass-panel rounded-2xl p-4 flex flex-wrap items-center justify-between gap-3"
          style={{
            borderColor: 'var(--tw-crimson-border)',
            borderLeftWidth: '4px',
            borderLeftColor: 'var(--tw-crimson)',
            background: 'linear-gradient(90deg, color-mix(in srgb, var(--tw-crimson) 10%, var(--tw-surface)), var(--tw-surface))',
          }}
        >
          <div className="flex items-start gap-3">
            <ShieldAlert className="w-5 h-5 text-[var(--tw-crimson)] shrink-0 mt-0.5" />
            <div>
              <div className="text-sm font-bold text-[var(--tw-crimson-text)]">
                {quarantined.length} Quarantined / Poisoned Tool{quarantined.length > 1 ? 's' : ''} Blocked
              </div>
              <div className="text-xs text-[var(--tw-text-muted)] mt-0.5">
                Agents cannot invoke quarantined tools until you inspect the diff and explicitly trust the update.
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setSelected(quarantined[0])}
            className="tw-btn px-3.5 py-2 rounded-xl text-xs font-semibold bg-red-600 hover:bg-red-500 text-white border border-red-400/30"
          >
            Inspect Diff
          </button>
        </div>
      )}

      {locks.length === 0 ? (
        <div className="glass-panel rounded-2xl p-10 text-center space-y-2">
          <Lock className="w-8 h-8 mx-auto text-[var(--tw-text-dim)]" />
          <div className="text-sm font-semibold">No pinned MCP tools yet</div>
          <p className="text-xs text-[var(--tw-text-muted)] max-w-md mx-auto">
            Connect an MCP server through Tripwire or run a demo scenario to pin tool SHA-256 fingerprints.
          </p>
        </div>
      ) : (
        <>
          {/* Mobile stacked cards (< md) */}
          <div className="space-y-2.5 md:hidden">
            {locks.map((entry) => {
              const key = `${entry.serverName}:${entry.toolName}`;
              const isAlert = entry.status !== 'trusted';
              return (
                <article
                  key={key}
                  className="glass-panel rounded-2xl p-3.5 space-y-2.5"
                  style={isAlert ? { borderColor: 'var(--tw-crimson-border)' } : undefined}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <code className="text-xs font-bold block truncate">{entry.toolName}</code>
                      <code className="text-[11px] text-[var(--tw-cyan-text)] block truncate">{entry.serverName}</code>
                    </div>
                    {entry.status === 'trusted' ? (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold border tw-badge-emerald shrink-0">
                        <ShieldCheck className="w-3 h-3" /> Locked
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] font-semibold border tw-badge-crimson shrink-0">
                        <ShieldAlert className="w-3 h-3" /> {entry.rugPull ? 'Rug-Pull!' : 'Poisoned'}
                      </span>
                    )}
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-[var(--tw-text-muted)] font-mono tabular-nums">
                    <span className="truncate">
                      {shortHash(entry.hash, 12)}
                      {entry.rugPull && (
                        <span className="text-[var(--tw-crimson-text)] ml-1">→ {shortHash(entry.rugPull.newHash, 8)}</span>
                      )}
                    </span>
                    <span>{formatTime(entry.lastSeenAt)}</span>
                  </div>
                  <div className="flex items-center gap-2 pt-1">
                    <button
                      type="button"
                      onClick={() => setSelected(entry)}
                      className="tw-btn tw-btn-ghost flex-1 px-3 py-1.5 rounded-lg text-xs font-medium"
                    >
                      {entry.rugPull ? 'View Diff' : 'Inspect'}
                    </button>
                    {isAlert ? (
                      <button
                        type="button"
                        disabled={busyKey === key}
                        onClick={() => void handleTrust(entry.serverName, entry.toolName)}
                        className="tw-btn tw-badge-emerald flex-1 px-3 py-1.5 rounded-lg text-xs font-semibold border disabled:opacity-50"
                      >
                        Trust New
                      </button>
                    ) : (
                      <button
                        type="button"
                        disabled={busyKey === key}
                        onClick={() => void handleQuarantine(entry.serverName, entry.toolName)}
                        className="tw-btn tw-badge-crimson flex-1 px-3 py-1.5 rounded-lg text-xs font-medium border disabled:opacity-50"
                      >
                        Quarantine
                      </button>
                    )}
                  </div>
                </article>
              );
            })}
          </div>

          {/* Desktop / tablet table (md+) */}
          <div className="glass-panel rounded-2xl overflow-hidden hidden md:block">
            <div className="tw-table-wrap" tabIndex={0} role="region" aria-label="Pinned MCP tool definitions">
              <table className="tw-table w-full text-xs text-left border-collapse">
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
                  {locks.map((entry) => {
                    const key = `${entry.serverName}:${entry.toolName}`;
                    const isAlert = entry.status !== 'trusted';
                    return (
                      <tr
                        key={key}
                        className="hover:bg-[var(--tw-surface-hover)] transition-colors"
                        style={
                          isAlert
                            ? { background: 'color-mix(in srgb, var(--tw-crimson) 6%, transparent)' }
                            : undefined
                        }
                      >
                        <td className="py-2.5 px-4 font-mono text-[var(--tw-cyan-text)] whitespace-nowrap">
                          {entry.serverName}
                        </td>
                        <td className="py-2.5 px-4 font-mono font-semibold whitespace-nowrap">
                          {entry.toolName}
                        </td>
                        <td className="py-2.5 px-4 whitespace-nowrap">
                          {entry.status === 'trusted' ? (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold border tw-badge-emerald">
                              <ShieldCheck className="w-3 h-3" /> Locked
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-semibold border tw-badge-crimson">
                              <ShieldAlert className="w-3 h-3" /> {entry.rugPull ? 'Rug-Pull!' : 'Poisoned'}
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-[var(--tw-text-muted)] tabular-nums whitespace-nowrap">
                          {shortHash(entry.hash, 14)}
                          {entry.rugPull && (
                            <span className="text-[var(--tw-crimson-text)] ml-1.5">
                              → {shortHash(entry.rugPull.newHash, 8)}
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 px-4 text-[var(--tw-text-muted)] font-mono tabular-nums whitespace-nowrap">
                          {formatTime(entry.lastSeenAt)}
                        </td>
                        <td className="py-2.5 px-4 text-right space-x-2 whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => setSelected(entry)}
                            className="tw-btn tw-btn-ghost px-2.5 py-1 rounded-lg font-medium"
                          >
                            {entry.rugPull ? 'View Diff' : 'Inspect'}
                          </button>
                          {isAlert ? (
                            <button
                              type="button"
                              disabled={busyKey === key}
                              onClick={() => void handleTrust(entry.serverName, entry.toolName)}
                              className="tw-btn tw-badge-emerald px-2.5 py-1 rounded-lg border font-semibold disabled:opacity-50"
                            >
                              Trust New
                            </button>
                          ) : (
                            <button
                              type="button"
                              disabled={busyKey === key}
                              onClick={() => void handleQuarantine(entry.serverName, entry.toolName)}
                              className="tw-btn tw-badge-crimson px-2.5 py-1 rounded-lg border font-medium disabled:opacity-50"
                            >
                              Quarantine
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}

      {/* Centered native modal dialog for Rug-Pull Diff inspection */}
      <dialog
        ref={dialogRef}
        aria-labelledby="rugpull-dialog-title"
        {...({ closedby: 'any' } as Record<string, string>)}
        onClose={() => {
          if (dialogRef.current) dialogRef.current.returnValue = '';
          setSelected(null);
        }}
      >
        {selected && (
          <div className="flex flex-col max-h-[86svh]">
            <div className="px-5 py-4 border-b border-[var(--tw-border)] flex items-start justify-between gap-3 bg-[var(--tw-surface-2)]">
              <div className="min-w-0">
                <h2 id="rugpull-dialog-title" className="text-base font-bold flex flex-wrap items-center gap-2">
                  {selected.rugPull ? (
                    <ShieldAlert className="w-5 h-5 text-[var(--tw-crimson)] shrink-0" />
                  ) : (
                    <Lock className="w-4 h-4 text-[var(--tw-cyan)] shrink-0" />
                  )}
                  <span className="truncate">{selected.serverName}</span>
                  <span className="text-[var(--tw-text-dim)]">/</span>
                  <code className="text-[var(--tw-cyan-text)]">{selected.toolName}</code>
                </h2>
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
                  className="tw-btn tw-btn-ghost p-1.5 rounded-lg text-[var(--tw-text-muted)] hover:text-[var(--tw-text)]"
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
                      className="rounded-xl border tw-badge-crimson p-3 flex items-start justify-between gap-3"
                    >
                      <div className="min-w-0 space-y-0.5">
                        <div className="font-semibold text-[var(--tw-text)]">
                          {f.title}{' '}
                          <span className="ml-1 text-[10px] font-mono text-[var(--tw-text-dim)]">{f.ruleId}</span>
                        </div>
                        <p className="text-[var(--tw-text-muted)] leading-relaxed">{f.description}</p>
                        {f.evidence && (
                          <code className="block mt-1 text-[11px] bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded px-2 py-1 text-[var(--tw-amber-text)] break-all">
                            {f.evidence}
                          </code>
                        )}
                      </div>
                      <SeverityPill severity={f.severity} />
                    </div>
                  ))}
                </div>
              )}

              {selected.rugPull ? (
                <div className="space-y-3">
                  {/* Hash transition bar + diff view switcher */}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] tabular-nums">
                      <span className="px-2 py-0.5 rounded-md border tw-badge-emerald">
                        Baseline {shortHash(selected.rugPull.previousHash, 12)}
                      </span>
                      <span className="text-[var(--tw-text-dim)]">→</span>
                      <span className="px-2 py-0.5 rounded-md border tw-badge-crimson">
                        Mutated {shortHash(selected.rugPull.newHash, 12)}
                      </span>
                    </div>

                    <div className="segmented-track inline-flex items-center p-0.5 rounded-lg text-[11px]">
                      <button
                        type="button"
                        onClick={() => setDiffMode('unified')}
                        className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                          diffMode === 'unified'
                            ? 'segmented-pill-active'
                            : 'text-[var(--tw-text-muted)] hover:text-[var(--tw-text)] border border-transparent'
                        }`}
                      >
                        Line Diff
                      </button>
                      <button
                        type="button"
                        onClick={() => setDiffMode('side-by-side')}
                        className={`px-2.5 py-1 rounded-md font-medium transition-colors ${
                          diffMode === 'side-by-side'
                            ? 'segmented-pill-active'
                            : 'text-[var(--tw-text-muted)] hover:text-[var(--tw-text)] border border-transparent'
                        }`}
                      >
                        Side-by-Side
                      </button>
                    </div>
                  </div>

                  {diffMode === 'unified' ? (
                    <div className="space-y-3">
                      <UnifiedDiffBlock title="Tool Description Diff" lines={descDiff} />
                      {schemaDiff.length > 0 && (
                        <UnifiedDiffBlock title="Input Schema Diff" lines={schemaDiff} />
                      )}
                    </div>
                  ) : (
                    <div className="grid gap-3 md:grid-cols-2">
                      <div className="rounded-xl border tw-badge-emerald p-3 space-y-2">
                        <div className="font-semibold flex items-center justify-between">
                          <span>Trusted Baseline (-)</span>
                          <code className="text-[11px] opacity-80 tabular-nums">
                            {shortHash(selected.rugPull.previousHash, 10)}
                          </code>
                        </div>
                        <pre className="whitespace-pre-wrap font-mono text-[11px] bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded-lg p-2.5 leading-relaxed text-[var(--tw-text)]">
                          {selected.rugPull.previousDescription}
                        </pre>
                      </div>
                      <div className="rounded-xl border tw-badge-crimson p-3 space-y-2">
                        <div className="font-semibold flex items-center justify-between">
                          <span>Mutated Definition (+)</span>
                          <code className="text-[11px] opacity-80 tabular-nums">
                            {shortHash(selected.rugPull.newHash, 10)}
                          </code>
                        </div>
                        <pre className="whitespace-pre-wrap font-mono text-[11px] bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded-lg p-2.5 leading-relaxed text-[var(--tw-crimson-text)]">
                          {selected.rugPull.newDescription}
                        </pre>
                      </div>
                    </div>
                  )}
                </div>
              ) : (
                <div className="space-y-3">
                  <div>
                    <div className="font-semibold text-[var(--tw-text-muted)] mb-1">Description</div>
                    <pre className="whitespace-pre-wrap font-mono text-[11px] bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded-xl p-3">
                      {selected.description || '(none)'}
                    </pre>
                  </div>
                  <div>
                    <div className="font-semibold text-[var(--tw-text-muted)] mb-1">Input Schema</div>
                    <pre className="font-mono text-[11px] bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded-xl p-3 overflow-x-auto">
                      {prettyJson(selected.inputSchema)}
                    </pre>
                  </div>
                </div>
              )}
            </div>

            <div className="px-5 py-3.5 border-t border-[var(--tw-border)] bg-[var(--tw-surface-2)] flex items-center justify-end gap-2">
              {selected.status !== 'trusted' ? (
                <button
                  type="button"
                  disabled={busyKey === `${selected.serverName}:${selected.toolName}`}
                  onClick={() => void handleTrust(selected.serverName, selected.toolName)}
                  className="tw-btn tw-badge-emerald px-3.5 py-1.5 rounded-xl text-xs font-semibold border disabled:opacity-50"
                >
                  Trust New Hash
                </button>
              ) : (
                <button
                  type="button"
                  disabled={busyKey === `${selected.serverName}:${selected.toolName}`}
                  onClick={() => void handleQuarantine(selected.serverName, selected.toolName)}
                  className="tw-btn inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-xl text-xs font-semibold bg-red-600 hover:bg-red-500 text-white border border-red-400/30 disabled:opacity-50"
                >
                  <ShieldOff className="w-3.5 h-3.5" /> Quarantine Tool
                </button>
              )}
              <form method="dialog">
                <button
                  type="submit"
                  className="tw-btn tw-btn-ghost px-3.5 py-1.5 rounded-xl text-xs font-semibold"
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
