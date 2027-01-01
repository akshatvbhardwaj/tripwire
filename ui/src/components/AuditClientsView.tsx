import { useEffect, useState } from 'react';
import { Check, Copy, Download, FileCode, Laptop, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { AuditVerificationResult, DiscoveredClient } from '../types';

export function AuditClientsView() {
  const [verification, setVerification] = useState<AuditVerificationResult | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [clients, setClients] = useState<DiscoveredClient[]>([]);
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const loadClients = async () => {
    try {
      const res = await fetch('/api/clients/discover');
      if (res.ok) setClients((await res.json()) as DiscoveredClient[]);
    } catch {
      // handled gracefully
    }
  };

  const runVerify = async () => {
    setVerifying(true);
    setVerifyError(null);
    try {
      const res = await fetch('/api/audit/verify');
      if (res.ok) {
        setVerification((await res.json()) as AuditVerificationResult);
      } else {
        setVerifyError(`Verification request failed (HTTP ${res.status})`);
      }
    } catch {
      setVerifyError('Could not reach Tripwire Hub to verify audit chain.');
    } finally {
      setVerifying(false);
    }
  };

  useEffect(() => {
    void loadClients();
    void runVerify();
  }, []);

  const copyCmd = async (id: string, cmd: string) => {
    await navigator.clipboard.writeText(cmd);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 1600);
  };

  return (
    <div className="space-y-5">
      <div>
        <h2 className="text-lg font-bold tracking-tight">Audit Ledger &amp; AI Client Setup</h2>
        <p className="text-xs text-[var(--tw-text-muted)]">
          Cryptographically hash-chained SQLite audit history and 1-command client wrapping.
        </p>
      </div>

      {/* Audit verification card */}
      <div className="panel rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            {verification?.valid ? (
              <div className="w-10 h-10 rounded-xl bg-emerald-500/15 border border-emerald-500/35 flex items-center justify-center text-emerald-400">
                <ShieldCheck className="w-5 h-5" />
              </div>
            ) : (
              <div className="w-10 h-10 rounded-xl bg-red-500/15 border border-red-500/35 flex items-center justify-center text-red-400">
                <ShieldAlert className="w-5 h-5" />
              </div>
            )}
            <div>
              <div className="text-sm font-bold">
                {verifyError
                  ? 'Audit Chain Verification Unavailable'
                  : verification
                  ? verification.valid
                    ? `SHA-256 Hash Chain VERIFIED INTACT`
                    : `TAMPER DETECTED at Entry #${verification.brokenAtSeq}`
                  : 'Checking Audit Chain…'}
              </div>
              <div className="text-xs text-[var(--tw-text-muted)] font-mono">
                {verifyError
                  ? verifyError
                  : verification
                  ? `${verification.totalEntries} entries · Latest: ${verification.latestHash.slice(0, 22)}…`
                  : 'Calculating cryptographic digest…'}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={verifying}
              onClick={() => void runVerify()}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-emerald-600/20 hover:bg-emerald-600/35 text-emerald-300 border border-emerald-500/40 disabled:opacity-50"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              {verifying ? 'Verifying…' : 'Verify SHA-256 Chain'}
            </button>
            <a
              href="/api/audit/export?format=json"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-white/5 hover:bg-white/10 border border-[var(--tw-border-strong)]"
            >
              <Download className="w-3.5 h-3.5" /> Export JSON
            </a>
            <a
              href="/api/audit/export?format=html"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600/20 hover:bg-cyan-600/35 text-cyan-300 border border-cyan-500/35"
            >
              <FileCode className="w-3.5 h-3.5" /> HTML Report
            </a>
          </div>
        </div>
      </div>

      {/* Auto-detected AI clients */}
      <div className="panel rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--tw-border)] bg-[var(--tw-surface-2)] flex items-center justify-between">
          <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wider text-[var(--tw-text-muted)]">
            <Laptop className="w-4 h-4 text-cyan-400" />
            Detected AI Coding Clients
          </div>
          <span className="text-[11px] text-[var(--tw-text-dim)]">
            {clients.filter((c) => c.exists).length} config(s) detected locally
          </span>
        </div>

        <div className="divide-y divide-[var(--tw-border)]">
          {clients.map((c) => {
            const cmd = `npx @akshatvbhardwaj/tripwire wrap ${c.id}`;
            return (
              <div key={c.id} className="px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-sm">{c.name}</span>
                    {c.exists ? (
                      <span className="px-2 py-0.5 rounded-full text-[10px] font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/30">
                        {c.servers.length} server{c.servers.length === 1 ? '' : 's'}
                      </span>
                    ) : (
                      <span className="px-2 py-0.5 rounded-full text-[10px] bg-white/5 text-[var(--tw-text-dim)]">
                        Not detected
                      </span>
                    )}
                    {c.hasBackup && (
                      <span className="px-2 py-0.5 rounded-full text-[10px] bg-cyan-500/15 text-cyan-300">
                        Backup saved
                      </span>
                    )}
                  </div>
                  <code className="block text-[11px] text-[var(--tw-text-dim)] mt-0.5 truncate">
                    {c.configPath}
                  </code>
                </div>

                <div className="flex items-center gap-2">
                  <code className="hidden sm:block text-[11px] bg-black/30 border border-[var(--tw-border)] rounded px-2.5 py-1 text-cyan-300">
                    {cmd}
                  </code>
                  <button
                    type="button"
                    onClick={() => void copyCmd(c.id, cmd)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-white/5 hover:bg-white/10 border border-[var(--tw-border-strong)] font-medium"
                  >
                    {copiedId === c.id ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" /> Copy
                      </>
                    )}
                  </button>
                </div>
              </div>
            );
          })}
        </div>
      </div>
    </div>
  );
}
