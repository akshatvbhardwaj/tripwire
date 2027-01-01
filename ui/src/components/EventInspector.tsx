import { useEffect } from 'react';
import { Clock, Hash, KeyRound, ShieldCheck, X } from 'lucide-react';
import type { McpEvent } from '../types';
import { CopyButton, DecisionBadge, formatTime, prettyJson, SeverityPill } from './Badges';

interface EventInspectorProps {
  event: McpEvent;
  onClose: () => void;
  onError?: (msg: string) => void;
}

export function EventInspector({ event, onClose, onError }: EventInspectorProps) {
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape' && !document.querySelector('dialog[open]')) {
        onClose();
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  const sanitizedJson = prettyJson({
    id: event.id,
    seq: event.seq,
    timestamp: event.timestamp,
    serverName: event.serverName,
    toolName: event.toolName,
    method: event.method,
    direction: event.direction,
    decision: event.decision,
    severity: event.severity,
    latencyMs: event.latencyMs,
    secretsRedacted: event.secretsRedacted,
    secretTypes: event.secretTypes,
    ruleMatched: event.ruleMatched,
    findings: event.findings,
    requestPreview: event.requestPreview,
    responsePreview: event.responsePreview,
  });

  const receiptJson = prettyJson({
    eventId: event.id,
    seq: event.seq,
    timestamp: event.timestamp,
    serverName: event.serverName,
    toolName: event.toolName,
    decision: event.decision,
    eventHash: event.eventHash ?? null,
    prevHash: event.prevHash ?? null,
  });

  return (
    <>
      {/* Overlay backdrop on viewports < 2xl so traffic table is never squeezed */}
      <button
        type="button"
        aria-label="Dismiss event inspector"
        onClick={onClose}
        className="fixed inset-0 z-40 bg-[var(--tw-backdrop-overlay)] backdrop-blur-[2px] 2xl:hidden cursor-default border-0 p-0"
      />

      <aside
        aria-label="Event deep inspector"
        className="inspector-enter inspector-surface fixed inset-y-0 right-0 z-50 w-full max-w-[460px] h-[100svh] border-l border-[var(--tw-border-strong)] flex flex-col overflow-hidden 2xl:static 2xl:z-auto 2xl:w-[420px] 2xl:max-w-none 2xl:h-[calc(100svh-2rem)] 2xl:sticky 2xl:top-4 2xl:rounded-2xl 2xl:border"
      >
        {/* Header */}
        <div className="px-4 py-3.5 border-b border-[var(--tw-border)] bg-[var(--tw-surface-2)] flex items-start justify-between gap-2 shrink-0">
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <code className="text-sm font-bold text-[var(--tw-cyan-text)] truncate">{event.toolName}</code>
              <DecisionBadge decision={event.decision} />
            </div>
            <div className="text-[11px] text-[var(--tw-text-muted)] flex flex-wrap items-center gap-x-3 gap-y-0.5 tabular-nums">
              <span className="font-mono">{event.serverName}</span>
              <span className="inline-flex items-center gap-1 font-mono">
                <Clock className="w-3 h-3" /> {formatTime(event.timestamp)} · {event.latencyMs}ms
              </span>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="tw-btn tw-btn-ghost p-1.5 rounded-lg text-[var(--tw-text-muted)] hover:text-[var(--tw-text)] shrink-0"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Quick Copy Bar */}
        <div className="px-4 py-2.5 border-b border-[var(--tw-border)] bg-[var(--tw-code-bg)] flex flex-wrap items-center gap-2 shrink-0">
          <CopyButton
            text={event.eventHash ? receiptJson : sanitizedJson}
            label="Copy SHA-256 Receipt"
            copiedLabel="Receipt Copied"
            onError={onError}
          />
          <CopyButton
            text={sanitizedJson}
            label="Copy Sanitized JSON"
            copiedLabel="JSON Copied"
            onError={onError}
          />
        </div>

        {/* Scrollable Content */}
        <div className="p-4 space-y-4 overflow-y-auto text-xs flex-1 min-h-0">
          {/* Metadata strip */}
          <div className="grid grid-cols-2 gap-2">
            <div className="panel-elevated rounded-xl p-2.5">
              <div className="text-[10px] uppercase tracking-wider text-[var(--tw-text-dim)]">Method</div>
              <code className="font-semibold mt-0.5 block truncate">{event.method}</code>
            </div>
            <div className="panel-elevated rounded-xl p-2.5">
              <div className="text-[10px] uppercase tracking-wider text-[var(--tw-text-dim)]">Severity</div>
              <div className="mt-1">
                <SeverityPill severity={event.severity} />
              </div>
            </div>
            <div className="panel-elevated rounded-xl p-2.5">
              <div className="text-[10px] uppercase tracking-wider text-[var(--tw-text-dim)]">Rule Matched</div>
              <code className="text-[var(--tw-cyan-text)] mt-0.5 block truncate">{event.ruleMatched ?? 'default'}</code>
            </div>
            <div className="panel-elevated rounded-xl p-2.5">
              <div className="text-[10px] uppercase tracking-wider text-[var(--tw-text-dim)]">DLP Redactions</div>
              <div className="mt-0.5 font-semibold flex items-center gap-1 tabular-nums">
                {event.secretsRedacted > 0 ? (
                  <span className="text-[var(--tw-amber-text)] inline-flex items-center gap-1">
                    <KeyRound className="w-3 h-3" /> {event.secretsRedacted} scrubbed
                  </span>
                ) : (
                  <span className="text-[var(--tw-emerald-text)]">0 secrets</span>
                )}
              </div>
            </div>
          </div>

          {event.secretTypes && event.secretTypes.length > 0 && (
            <div className="flex flex-wrap gap-1.5">
              {event.secretTypes.map((st) => (
                <span
                  key={st}
                  className="text-[10px] font-mono px-2 py-0.5 rounded-md border tw-badge-amber"
                >
                  {st}
                </span>
              ))}
            </div>
          )}

          {/* Threat Findings */}
          {event.findings.length > 0 && (
            <div>
              <h3 className="text-[10px] font-semibold uppercase tracking-wider text-[var(--tw-text-muted)] mb-2">
                Threat &amp; DLP Findings ({event.findings.length})
              </h3>
              <div className="space-y-2">
                {event.findings.map((f, idx) => (
                  <div
                    key={`${f.ruleId}-${idx}`}
                    className="rounded-xl border tw-badge-crimson p-3 space-y-1"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <span className="font-semibold text-[var(--tw-text)]">{f.title}</span>
                      <SeverityPill severity={f.severity} />
                    </div>
                    <div className="text-[10px] font-mono text-[var(--tw-text-dim)]">
                      {f.ruleId} · {f.category}
                    </div>
                    <p className="text-[var(--tw-text-muted)] leading-relaxed">{f.description}</p>
                    {f.evidence && (
                      <code className="block bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded-lg px-2.5 py-1.5 text-[11px] text-[var(--tw-amber-text)] break-all">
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
            <div className="flex items-center justify-between gap-2 mb-1.5">
              <h3 className="text-[10px] font-semibold uppercase tracking-wider text-[var(--tw-text-muted)]">
                Request Arguments (Sanitized)
              </h3>
              <CopyButton
                text={prettyJson(event.requestPreview)}
                label="Copy"
                className="py-0.5 px-2 text-[10px]"
                onError={onError}
              />
            </div>
            <pre className="bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded-xl p-3 font-mono text-[11px] leading-relaxed overflow-x-auto max-h-52">
              {prettyJson(event.requestPreview)}
            </pre>
          </div>

          {/* Response Payload */}
          <div>
            <div className="flex items-center justify-between gap-2 mb-1.5">
              <h3 className="text-[10px] font-semibold uppercase tracking-wider text-[var(--tw-text-muted)]">
                Response Preview (DLP-Safe)
              </h3>
              <CopyButton
                text={prettyJson(event.responsePreview)}
                label="Copy"
                className="py-0.5 px-2 text-[10px]"
                onError={onError}
              />
            </div>
            <pre className="bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded-xl p-3 font-mono text-[11px] leading-relaxed overflow-x-auto max-h-56">
              {prettyJson(event.responsePreview)}
            </pre>
          </div>

          {/* Cryptographic Hash Receipt */}
          <div className="rounded-xl border tw-badge-emerald p-3 space-y-2">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-[var(--tw-emerald-text)] font-semibold">
                <ShieldCheck className="w-4 h-4" />
                Tamper-Evident Audit Receipt
              </div>
              {event.seq !== undefined && (
                <span className="text-[10px] font-mono tabular-nums text-[var(--tw-text-dim)]">
                  #{event.seq}
                </span>
              )}
            </div>
            <div className="text-[11px] text-[var(--tw-text-muted)] space-y-1.5 font-mono tabular-nums break-all">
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
    </>
  );
}
