import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import type { Decision, Severity } from '../types';

export function TripwireLogo({ className = 'w-7 h-7' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
      <rect width="36" height="36" rx="10" fill="url(#tw-obsidian)" stroke="rgba(255,255,255,0.12)" strokeWidth="1" />
      <path
        d="M18 6.5L27.5 10.4V17.6C27.5 23.3 23.4 27.7 18 29.3C12.6 27.7 8.5 23.3 8.5 17.6V10.4L18 6.5Z"
        stroke="#22D3EE"
        strokeWidth="1.65"
        fill="rgba(34,211,238,0.09)"
      />
      <line x1="6" y1="18.5" x2="30" y2="18.5" stroke="#EF4444" strokeWidth="1.9" strokeLinecap="round" />
      <circle cx="18" cy="18.5" r="3" fill="#EF4444" />
      <circle cx="18" cy="18.5" r="1.15" fill="#FEF2F2" />
      <defs>
        <linearGradient id="tw-obsidian" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
          <stop stopColor="#0D1321" />
          <stop offset="1" stopColor="#070A11" />
        </linearGradient>
      </defs>
    </svg>
  );
}

const DECISION_STYLES: Record<Decision, string> = {
  allow: 'tw-badge-emerald',
  block: 'tw-badge-crimson',
  redact: 'tw-badge-amber',
  mock: 'tw-badge-cyan',
  edited: 'tw-badge-indigo',
  pending: 'tw-badge-amber',
};

const DECISION_DOT: Record<Decision, string> = {
  allow: 'bg-[var(--tw-emerald)]',
  block: 'bg-[var(--tw-crimson)]',
  redact: 'bg-[var(--tw-amber)]',
  mock: 'bg-[var(--tw-cyan)]',
  edited: 'bg-[var(--tw-indigo)]',
  pending: 'bg-[var(--tw-amber)] live-dot-pulse',
};

export function DecisionBadge({ decision }: { decision: Decision }) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded-full text-[10px] font-semibold uppercase tracking-wider border ${DECISION_STYLES[decision]}`}
    >
      <span className={`w-1.5 h-1.5 rounded-full ${DECISION_DOT[decision]}`} aria-hidden="true" />
      {decision}
    </span>
  );
}

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: 'tw-badge-crimson',
  high: 'tw-badge-amber',
  medium: 'tw-badge-cyan',
  low: 'bg-[var(--tw-btn-bg)] text-[var(--tw-text-muted)] border-[var(--tw-border-strong)]',
};

export function SeverityPill({ severity }: { severity: Severity }) {
  return (
    <span
      className={`inline-flex items-center px-1.5 py-0.5 rounded text-[10px] font-bold uppercase tracking-wider border ${SEVERITY_STYLES[severity]}`}
    >
      {severity}
    </span>
  );
}

export function formatTime(iso: string): string {
  try {
    const d = new Date(iso);
    return d.toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
  } catch {
    return iso;
  }
}

export function shortHash(hash: string | undefined, len = 12): string {
  if (!hash) return '—';
  return hash.length > len ? `${hash.slice(0, len)}…` : hash;
}

export function prettyJson(val: unknown): string {
  try {
    return JSON.stringify(val, null, 2);
  } catch {
    return String(val);
  }
}

export async function copyText(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // fall through to textarea fallback
  }
  try {
    const el = document.createElement('textarea');
    el.value = text;
    el.setAttribute('readonly', '');
    el.style.position = 'fixed';
    el.style.opacity = '0';
    document.body.appendChild(el);
    el.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(el);
    return ok;
  } catch {
    return false;
  }
}

export function CopyButton({
  text,
  label = 'Copy',
  copiedLabel = 'Copied',
  className = '',
  onError,
}: {
  text: string;
  label?: string;
  copiedLabel?: string;
  className?: string;
  onError?: (msg: string) => void;
}) {
  const [copied, setCopied] = useState(false);

  const handleClick = async () => {
    const ok = await copyText(text);
    if (!ok) {
      onError?.('Clipboard write was blocked by the browser.');
      return;
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1600);
  };

  return (
    <button
      type="button"
      onClick={() => void handleClick()}
      className={`tw-btn tw-btn-ghost inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-[11px] font-medium whitespace-nowrap ${className}`}
    >
      {copied ? (
        <>
          <Check className="w-3.5 h-3.5 text-[var(--tw-emerald)]" />
          <span className="text-[var(--tw-emerald-text)]">{copiedLabel}</span>
        </>
      ) : (
        <>
          <Copy className="w-3.5 h-3.5 text-[var(--tw-text-muted)]" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}
