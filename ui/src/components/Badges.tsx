import type { Decision, Severity } from '../types';

export function TripwireLogo({ className = 'w-7 h-7' }: { className?: string }) {
  return (
    <svg className={className} viewBox="0 0 36 36" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
      <rect width="36" height="36" rx="10" fill="url(#tw-grad)" />
      <path
        d="M18 6.5L28 10.6V17.6C28 23.4 23.7 27.9 18 29.5C12.3 27.9 8 23.4 8 17.6V10.6L18 6.5Z"
        stroke="#06B6D4"
        strokeWidth="1.8"
        fill="rgba(6,182,212,0.12)"
      />
      <line x1="6.5" y1="18.5" x2="29.5" y2="18.5" stroke="#EF4444" strokeWidth="2.1" strokeLinecap="round" />
      <circle cx="18" cy="18.5" r="3" fill="#EF4444" />
      <circle cx="18" cy="18.5" r="1.2" fill="#FEF2F2" />
      <defs>
        <linearGradient id="tw-grad" x1="0" y1="0" x2="36" y2="36" gradientUnits="userSpaceOnUse">
          <stop stopColor="#0F172A" />
          <stop offset="1" stopColor="#1E293B" />
        </linearGradient>
      </defs>
    </svg>
  );
}

const DECISION_STYLES: Record<Decision, string> = {
  allow: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  block: 'bg-red-500/15 text-red-400 border-red-500/35',
  redact: 'bg-amber-500/15 text-amber-300 border-amber-500/35',
  mock: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
  edited: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/35',
  pending: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
};

export function DecisionBadge({ decision }: { decision: Decision }) {
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold uppercase tracking-wide border ${DECISION_STYLES[decision]}`}
    >
      {decision}
    </span>
  );
}

const SEVERITY_STYLES: Record<Severity, string> = {
  critical: 'bg-red-500/20 text-red-400 border-red-500/40',
  high: 'bg-amber-500/20 text-amber-300 border-amber-500/35',
  medium: 'bg-sky-500/15 text-sky-300 border-sky-500/30',
  low: 'bg-slate-500/15 text-slate-400 border-slate-500/25',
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

export function prettyJson(val: unknown): string {
  try {
    return JSON.stringify(val, null, 2);
  } catch {
    return String(val);
  }
}
