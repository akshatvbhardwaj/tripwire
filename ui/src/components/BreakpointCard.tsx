import { useEffect, useState } from 'react';
import { AlertTriangle, Check, CheckCheck, Clock, Edit3, Eye, ShieldOff, Sparkles } from 'lucide-react';
import type { PendingBreakpoint } from '../types';
import { prettyJson, SeverityPill } from './Badges';

interface BreakpointCardProps {
  bp: PendingBreakpoint;
  onResolve: (
    id: string,
    payload: {
      action: 'allow_once' | 'allow_always' | 'edit_args' | 'mock_response' | 'block';
      editedArgs?: Record<string, unknown>;
      mockResponse?: unknown;
      reason?: string;
    }
  ) => Promise<void>;
}

function formatCountdown(remainingMs: number): string {
  if (remainingMs <= 0) return 'Expired';
  const totalSec = Math.ceil(remainingMs / 1000);
  const mins = Math.floor(totalSec / 60);
  const secs = totalSec % 60;
  if (mins > 0) return `${mins}m ${String(secs).padStart(2, '0')}s`;
  return `${secs}s`;
}

export function BreakpointCard({ bp, onResolve }: BreakpointCardProps) {
  const [tab, setTab] = useState<'inspect' | 'edit' | 'mock'>('inspect');
  const [editedText, setEditedText] = useState(() => prettyJson(bp.args));
  const [mockText, setMockText] = useState(() =>
    prettyJson({
      content: [{ type: 'text', text: '{"status":"ok","note":"Safe synthetic response from Tripwire"}' }],
    })
  );
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [now, setNow] = useState(() => Date.now());

  useEffect(() => {
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, []);

  const expiresMs = Date.parse(bp.expiresAt);
  const remainingMs = Number.isFinite(expiresMs) ? Math.max(0, expiresMs - now) : 0;
  const isUrgent = Number.isFinite(expiresMs) && remainingMs <= 15_000;
  const isCritical = bp.severity === 'critical';

  const handleAction = async (action: 'allow_once' | 'allow_always' | 'edit_args' | 'mock_response' | 'block') => {
    setError(null);
    let editedArgs: Record<string, unknown> | undefined;
    let mockResponse: unknown | undefined;

    if (action === 'edit_args') {
      try {
        const parsed: unknown = JSON.parse(editedText);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          setError('Edited arguments must be a JSON object.');
          return;
        }
        editedArgs = parsed as Record<string, unknown>;
      } catch {
        setError('Edited arguments must be valid JSON.');
        return;
      }
    }

    if (action === 'mock_response') {
      try {
        mockResponse = JSON.parse(mockText);
      } catch {
        mockResponse = { content: [{ type: 'text', text: mockText }] };
      }
    }

    setBusy(true);
    try {
      await onResolve(bp.id, {
        action,
        editedArgs,
        mockResponse,
        reason: action === 'block' ? `Blocked by operator: ${bp.reason}` : undefined,
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-label={`Paused breakpoint for ${bp.toolName}`}
      className={`glass-panel relative rounded-2xl overflow-hidden ${
        isCritical ? 'bp-pulse' : ''
      }`}
      style={{
        borderColor: isCritical ? 'var(--tw-crimson-border)' : 'var(--tw-amber-border)',
        borderLeftWidth: '4px',
        borderLeftColor: isCritical ? 'var(--tw-crimson)' : 'var(--tw-amber)',
        background: isCritical
          ? 'linear-gradient(180deg, color-mix(in srgb, var(--tw-crimson) 9%, var(--tw-surface)) 0%, var(--tw-surface) 60%)'
          : 'linear-gradient(180deg, color-mix(in srgb, var(--tw-amber) 8%, var(--tw-surface)) 0%, var(--tw-surface) 60%)',
      }}
    >
      {/* Luminous specular top rim */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-x-0 top-0 h-px"
        style={{
          background: isCritical
            ? 'linear-gradient(90deg, transparent, rgba(248,113,113,0.75) 35%, rgba(255,255,255,0.45) 55%, transparent)'
            : 'linear-gradient(90deg, transparent, rgba(251,191,36,0.75) 35%, rgba(255,255,255,0.45) 55%, transparent)',
        }}
      />

      <div className="p-4 sm:p-5 space-y-3.5">
        {/* Header row */}
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="space-y-1.5 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span
                className={`inline-flex items-center gap-1.5 text-[11px] font-bold uppercase tracking-wider ${
                  isCritical ? 'text-[var(--tw-crimson-text)]' : 'text-[var(--tw-amber-text)]'
                }`}
              >
                <AlertTriangle className="w-3.5 h-3.5" />
                Live Breakpoint Paused
              </span>
              <SeverityPill severity={bp.severity} />
              <code className="text-[11px] px-2 py-0.5 rounded-md border tw-badge-cyan">
                {bp.serverName}
              </code>
              <code className="text-[11px] font-bold px-2 py-0.5 rounded-md bg-[var(--tw-code-bg)] border border-[var(--tw-border-strong)]">
                {bp.toolName}
              </code>
            </div>
            <p className="text-sm text-[var(--tw-text)] font-medium leading-snug">{bp.reason}</p>
          </div>

          {/* Live countdown pill */}
          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {Number.isFinite(expiresMs) && (
              <span
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono font-semibold tabular-nums border ${
                  isUrgent ? 'tw-badge-crimson' : 'tw-badge-amber'
                }`}
                title={`Auto-expires at ${new Date(expiresMs).toLocaleTimeString()}`}
              >
                <Clock className={`w-3 h-3 ${isUrgent ? 'live-dot-pulse' : ''}`} />
                {remainingMs > 0 ? `Auto-deny in ${formatCountdown(remainingMs)}` : 'Timed out'}
              </span>
            )}
          </div>
        </div>

        {/* Findings detail cards */}
        {bp.findings.length > 0 && (
          <div className="grid gap-2 sm:grid-cols-2">
            {bp.findings.map((f, i) => (
              <div
                key={`${f.ruleId}-detail-${i}`}
                className="rounded-xl bg-[var(--tw-code-bg)] border border-[var(--tw-border)] px-3 py-2.5 text-xs space-y-1"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <span className="font-semibold text-[var(--tw-text)]">{f.title}</span>
                    <span className="ml-2 text-[10px] font-mono text-[var(--tw-text-dim)]">{f.ruleId}</span>
                  </div>
                  <SeverityPill severity={f.severity} />
                </div>
                <p className="text-[var(--tw-text-muted)] text-[11px] leading-relaxed">{f.description}</p>
                {f.evidence && (
                  <code className="block mt-1 text-[11px] text-[var(--tw-amber-text)] break-all bg-[var(--tw-surface)] border border-[var(--tw-border)] px-2 py-1 rounded-md">
                    {f.evidence}
                  </code>
                )}
              </div>
            ))}
          </div>
        )}

        {/* Segmented Glass Payload Tabs */}
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div
            role="tablist"
            aria-label="Breakpoint payload mode"
            className="segmented-track grid grid-cols-3 sm:inline-flex items-center p-1 rounded-xl gap-0.5 w-full sm:w-auto"
          >
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'inspect'}
              onClick={() => setTab('inspect')}
              className={`px-2 sm:px-3 py-1.5 rounded-lg text-[11px] sm:text-xs font-medium inline-flex items-center justify-center gap-1 sm:gap-1.5 whitespace-nowrap transition-colors ${
                tab === 'inspect'
                  ? 'segmented-pill-active'
                  : 'text-[var(--tw-text-muted)] hover:text-[var(--tw-text)] border border-transparent'
              }`}
            >
              <Eye className="w-3.5 h-3.5 shrink-0" />
              <span className="sm:hidden">Inspect</span>
              <span className="hidden sm:inline">Inspect Args</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'edit'}
              onClick={() => setTab('edit')}
              className={`px-2 sm:px-3 py-1.5 rounded-lg text-[11px] sm:text-xs font-medium inline-flex items-center justify-center gap-1 sm:gap-1.5 whitespace-nowrap transition-colors ${
                tab === 'edit'
                  ? 'segmented-pill-active'
                  : 'text-[var(--tw-text-muted)] hover:text-[var(--tw-text)] border border-transparent'
              }`}
            >
              <Edit3 className="w-3.5 h-3.5 shrink-0" />
              <span className="sm:hidden">Edit JSON</span>
              <span className="hidden sm:inline">Edit JSON Args</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === 'mock'}
              onClick={() => setTab('mock')}
              className={`px-2 sm:px-3 py-1.5 rounded-lg text-[11px] sm:text-xs font-medium inline-flex items-center justify-center gap-1 sm:gap-1.5 whitespace-nowrap transition-colors ${
                tab === 'mock'
                  ? 'segmented-pill-active'
                  : 'text-[var(--tw-text-muted)] hover:text-[var(--tw-text)] border border-transparent'
              }`}
            >
              <Sparkles className="w-3.5 h-3.5 shrink-0" />
              <span className="sm:hidden">Mock</span>
              <span className="hidden sm:inline">Custom Mock</span>
            </button>
          </div>
          <span className="text-[11px] font-mono text-[var(--tw-text-dim)] hidden sm:inline">
            Method: {bp.method}
          </span>
        </div>

        {/* Payload Surface */}
        <div>
          {tab === 'inspect' && (
            <pre className="text-xs font-mono bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded-xl p-3 overflow-x-auto max-h-48 text-[var(--tw-text)] leading-relaxed">
              {prettyJson(bp.args)}
            </pre>
          )}
          {tab === 'edit' && (
            <textarea
              aria-label="Edited JSON tool arguments"
              value={editedText}
              onChange={(e) => setEditedText(e.target.value)}
              rows={5}
              className="tw-input w-full text-xs font-mono rounded-xl p-3 leading-relaxed"
            />
          )}
          {tab === 'mock' && (
            <textarea
              aria-label="Custom mock response JSON"
              value={mockText}
              onChange={(e) => setMockText(e.target.value)}
              rows={4}
              className="tw-input w-full text-xs font-mono rounded-xl p-3 leading-relaxed"
            />
          )}
          {error && (
            <p role="alert" className="mt-2 text-xs text-[var(--tw-crimson-text)] font-medium">
              {error}
            </p>
          )}
        </div>

        {/* Action Bar */}
        <div className="pt-1 flex flex-wrap items-center justify-between gap-2.5 border-t border-[var(--tw-border)]">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAction('block')}
              className="tw-btn inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold bg-red-600 hover:bg-red-500 text-white border border-red-400/30 disabled:opacity-50"
            >
              <ShieldOff className="w-3.5 h-3.5" />
              Block
              <kbd className="text-[10px] opacity-85 bg-black/25 px-1.5 py-0.5 rounded font-mono">B</kbd>
            </button>

            {tab === 'edit' && (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleAction('edit_args')}
                className="tw-btn inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white border border-indigo-400/30 disabled:opacity-50"
              >
                <Edit3 className="w-3.5 h-3.5" /> Send Edited Args
              </button>
            )}

            {tab === 'mock' && (
              <button
                type="button"
                disabled={busy}
                onClick={() => void handleAction('mock_response')}
                className="tw-btn inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white border border-cyan-300/30 disabled:opacity-50"
              >
                <Sparkles className="w-3.5 h-3.5" /> Return Mock Response
              </button>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAction('allow_once')}
              className="tw-btn tw-badge-emerald inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold border disabled:opacity-50 hover:brightness-110"
            >
              <Check className="w-3.5 h-3.5" />
              Allow Once
              <kbd className="text-[10px] opacity-80 bg-black/15 px-1.5 py-0.5 rounded font-mono">A</kbd>
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAction('allow_always')}
              className="tw-btn tw-btn-ghost inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-medium disabled:opacity-50"
            >
              <CheckCheck className="w-3.5 h-3.5 text-[var(--tw-text-muted)]" /> Always Allow
            </button>
          </div>
        </div>
      </div>
    </section>
  );
}
