import { useState } from 'react';
import { AlertTriangle, Check, CheckCheck, Edit3, ShieldOff, Sparkles } from 'lucide-react';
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

  const handleAction = async (action: 'allow_once' | 'allow_always' | 'edit_args' | 'mock_response' | 'block') => {
    setError(null);
    let editedArgs: Record<string, unknown> | undefined;
    let mockResponse: unknown | undefined;

    if (action === 'edit_args') {
      try {
        editedArgs = JSON.parse(editedText) as Record<string, unknown>;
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

  const isCritical = bp.severity === 'critical';

  return (
    <section
      aria-label={`Paused breakpoint for ${bp.toolName}`}
      className={`rounded-xl border p-4 transition-all ${
        isCritical
          ? 'bg-red-950/25 border-red-500/50 bp-pulse'
          : 'bg-amber-950/20 border-amber-500/45'
      }`}
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <span className="inline-flex items-center gap-1.5 text-xs font-bold uppercase tracking-wider text-red-400">
              <AlertTriangle className="w-4 h-4" />
              Live Breakpoint Paused
            </span>
            <SeverityPill severity={bp.severity} />
            <code className="text-xs px-2 py-0.5 rounded bg-black/30 border border-white/10 text-cyan-300">
              {bp.serverName}
            </code>
            <code className="text-xs font-bold px-2 py-0.5 rounded bg-black/40 border border-white/10">
              {bp.toolName}
            </code>
          </div>
          <p className="text-sm text-[var(--tw-text)] font-medium">{bp.reason}</p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5">
          {bp.findings.slice(0, 4).map((f, i) => (
            <span
              key={`${f.ruleId}-${i}`}
              className="text-[11px] font-mono px-2 py-0.5 rounded bg-red-500/15 border border-red-500/30 text-red-300"
              title={f.description}
            >
              {f.ruleId}
            </span>
          ))}
        </div>
      </div>

      {/* Findings detail strip */}
      {bp.findings.length > 0 && (
        <div className="mt-3 grid gap-2 sm:grid-cols-2">
          {bp.findings.map((f, i) => (
            <div
              key={`${f.ruleId}-detail-${i}`}
              className="rounded-lg bg-black/25 border border-white/10 px-3 py-2 text-xs"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-[var(--tw-text)]">{f.title}</span>
                <SeverityPill severity={f.severity} />
              </div>
              <p className="text-[var(--tw-text-muted)] mt-0.5">{f.description}</p>
              {f.evidence && (
                <code className="block mt-1 text-[11px] text-amber-300/90 break-all bg-black/30 px-2 py-1 rounded">
                  {f.evidence}
                </code>
              )}
            </div>
          ))}
        </div>
      )}

      {/* Payload Tabs */}
      <div className="mt-3 flex items-center gap-1 border-b border-white/10 text-xs">
        <button
          type="button"
          onClick={() => setTab('inspect')}
          className={`px-3 py-1.5 font-medium border-b-2 transition-colors ${
            tab === 'inspect'
              ? 'border-cyan-400 text-cyan-300'
              : 'border-transparent text-[var(--tw-text-muted)] hover:text-[var(--tw-text)]'
          }`}
        >
          Inspect Args
        </button>
        <button
          type="button"
          onClick={() => setTab('edit')}
          className={`px-3 py-1.5 font-medium border-b-2 inline-flex items-center gap-1.5 transition-colors ${
            tab === 'edit'
              ? 'border-indigo-400 text-indigo-300'
              : 'border-transparent text-[var(--tw-text-muted)] hover:text-[var(--tw-text)]'
          }`}
        >
          <Edit3 className="w-3.5 h-3.5" /> Edit JSON Args
        </button>
        <button
          type="button"
          onClick={() => setTab('mock')}
          className={`px-3 py-1.5 font-medium border-b-2 inline-flex items-center gap-1.5 transition-colors ${
            tab === 'mock'
              ? 'border-cyan-400 text-cyan-300'
              : 'border-transparent text-[var(--tw-text-muted)] hover:text-[var(--tw-text)]'
          }`}
        >
          <Sparkles className="w-3.5 h-3.5" /> Custom Mock Response
        </button>
      </div>

      <div className="mt-2">
        {tab === 'inspect' && (
          <pre className="text-xs font-mono bg-black/35 border border-white/10 rounded-lg p-3 overflow-x-auto max-h-48">
            {prettyJson(bp.args)}
          </pre>
        )}
        {tab === 'edit' && (
          <textarea
            aria-label="Edited JSON tool arguments"
            value={editedText}
            onChange={(e) => setEditedText(e.target.value)}
            rows={5}
            className="w-full text-xs font-mono bg-black/40 border border-indigo-500/40 rounded-lg p-3 text-[var(--tw-text)] focus:outline-none focus:ring-2 focus:ring-indigo-500"
          />
        )}
        {tab === 'mock' && (
          <textarea
            aria-label="Custom mock response JSON"
            value={mockText}
            onChange={(e) => setMockText(e.target.value)}
            rows={4}
            className="w-full text-xs font-mono bg-black/40 border border-cyan-500/40 rounded-lg p-3 text-[var(--tw-text)] focus:outline-none focus:ring-2 focus:ring-cyan-500"
          />
        )}
        {error && <p className="mt-1.5 text-xs text-red-400">{error}</p>}
      </div>

      {/* Actions */}
      <div className="mt-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleAction('block')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-red-600 hover:bg-red-500 text-white transition-colors disabled:opacity-50"
          >
            <ShieldOff className="w-3.5 h-3.5" /> Block <kbd className="text-[10px] opacity-80 bg-black/25 px-1 rounded">B</kbd>
          </button>

          {tab === 'edit' && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAction('edit_args')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-indigo-600 hover:bg-indigo-500 text-white transition-colors disabled:opacity-50"
            >
              <Edit3 className="w-3.5 h-3.5" /> Send Edited Args
            </button>
          )}

          {tab === 'mock' && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleAction('mock_response')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white transition-colors disabled:opacity-50"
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
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600/20 hover:bg-emerald-600/35 text-emerald-300 border border-emerald-500/40 transition-colors disabled:opacity-50"
          >
            <Check className="w-3.5 h-3.5" /> Allow Once <kbd className="text-[10px] opacity-80 bg-black/25 px-1 rounded">A</kbd>
          </button>
          <button
            type="button"
            disabled={busy}
            onClick={() => void handleAction('allow_always')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium bg-white/5 hover:bg-white/10 text-[var(--tw-text-muted)] border border-[var(--tw-border-strong)] transition-colors disabled:opacity-50"
          >
            <CheckCheck className="w-3.5 h-3.5" /> Always Allow
          </button>
        </div>
      </div>
    </section>
  );
}
