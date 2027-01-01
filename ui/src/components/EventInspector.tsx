import { ShieldCheck, X, Hash, Clock, KeyRound } from 'lucide-react';
import type { McpEvent } from '../types';
import { DecisionBadge, formatTime, prettyJson, SeverityPill } from './Badges';

interface EventInspectorProps {
  event: McpEvent;
  onClose: () => void;
}

export function EventInspector({ event, onClose }: EventInspectorProps) {
  return (
    <aside
      aria-label="Event deep inspector"
      className="inspector-enter panel rounded-xl flex flex-col overflow-hidden xl:sticky xl:top-4 xl:max-h-[calc(100vh-2rem)]"
    >
      <div className="px-4 py-3 border-b border-[var(--tw-border)] flex items-center justify-between gap-2 bg-[var(--tw-surface-2)]">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <code className="text-sm font-bold text-cyan-300 truncate">{event.toolName}</code>
            <DecisionBadge decision={event.decision} />
          </div>
          <div className="text-xs text-[var(--tw-text-muted)] flex items-center gap-3 mt-1">
            <span>{event.serverName}</span>
            <span className="inline-flex items-center gap-1">
              <Clock className="w-3 h-3" /> {formatTime(event.timestamp)} · {event.latencyMs}ms
            </span>
          </div>
        </div>
        <button
          type="button"
          onClick={onClose}
          aria-label="Close inspector"
          className="p-1.5 rounded-lg hover:bg-white/10 text-[var(--tw-text-muted)] hover:text-[var(--tw-text)] transition-colors"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      <div className="p-4 space-y-4 overflow-y-auto text-xs flex-1">
        {/* Metadata strip */}
        <div className="grid grid-cols-2 gap-2">
          <div className="panel-elevated rounded-lg p-2.5">
            <div className="text-[10px] uppercase tracking-wider text-[var(--tw-text-dim)]">Method</div>
            <code className="font-semibold mt-0.5 block">{event.method}</code>
          </div>
          <div className="panel-elevated rounded-lg p-2.5">
            <div className="text-[10px] uppercase tracking-wider text-[var(--tw-text-dim)]">Severity</div>
            <div className="mt-1">
              <SeverityPill severity={event.severity} />
            </div>
          </div>
          <div className="panel-elevated rounded-lg p-2.5">
            <div className="text-[10px] uppercase tracking-wider text-[var(--tw-text-dim)]">Rule Matched</div>
            <code className="text-cyan-300 mt-0.5 block truncate">{event.ruleMatched ?? 'default'}</code>
          </div>
          <div className="panel-elevated rounded-lg p-2.5">
            <div className="text-[10px] uppercase tracking-wider text-[var(--tw-text-dim)]">DLP Redactions</div>
            <div className="mt-0.5 font-semibold flex items-center gap-1">
              {event.secretsRedacted > 0 ? (
                <span className="text-amber-300 inline-flex items-center gap-1">
                  <KeyRound className="w-3 h-3" /> {event.secretsRedacted} scrubbed
                </span>
              ) : (
                <span className="text-emerald-400">0 secrets</span>
              )}
            </div>
          </div>
        </div>

        {/* Threat Findings */}
        {event.findings.length > 0 && (
          <div>
            <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--tw-text-muted)] mb-2">
              Threat &amp; DLP Findings ({event.findings.length})
            </h3>
            <div className="space-y-2">
              {event.findings.map((f, idx) => (
                <div
                  key={`${f.ruleId}-${idx}`}
                  className="rounded-lg border border-red-500/30 bg-red-500/10 p-2.5 space-y-1"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-[var(--tw-text)]">{f.title}</span>
                    <SeverityPill severity={f.severity} />
                  </div>
                  <p className="text-[var(--tw-text-muted)]">{f.description}</p>
                  {f.evidence && (
                    <code className="block bg-black/30 rounded px-2 py-1 text-[11px] text-amber-300 break-all">
                      {f.evidence}
                    </code>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}

        {/* Request Payload */}
        <div>
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--tw-text-muted)] mb-1.5">
            Request Arguments (Sanitized)
          </h3>
          <pre className="bg-black/35 border border-[var(--tw-border)] rounded-lg p-3 font-mono overflow-x-auto max-h-48">
            {prettyJson(event.requestPreview)}
          </pre>
        </div>

        {/* Response Payload */}
        <div>
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-[var(--tw-text-muted)] mb-1.5">
            Response Preview (DLP-Safe)
          </h3>
          <pre className="bg-black/35 border border-[var(--tw-border)] rounded-lg p-3 font-mono overflow-x-auto max-h-56">
            {prettyJson(event.responsePreview)}
          </pre>
        </div>

        {/* Cryptographic Hash Receipt */}
        <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-3 space-y-1.5">
          <div className="flex items-center gap-1.5 text-emerald-400 font-semibold">
            <ShieldCheck className="w-4 h-4" />
            Tamper-Evident Audit Receipt
          </div>
          <div className="text-[11px] text-[var(--tw-text-muted)] space-y-1 font-mono break-all">
            <div className="flex items-start gap-1.5">
              <Hash className="w-3 h-3 mt-0.5 shrink-0 text-[var(--tw-text-dim)]" />
              <span>
                <strong className="text-[var(--tw-text)]">Event:</strong> {event.eventHash ?? '—'}
              </span>
            </div>
            <div className="flex items-start gap-1.5">
              <Hash className="w-3 h-3 mt-0.5 shrink-0 text-[var(--tw-text-dim)]" />
              <span>
                <strong className="text-[var(--tw-text)]">Prev:</strong> {event.prevHash ?? '—'}
              </span>
            </div>
          </div>
        </div>
      </div>
    </aside>
  );
}
