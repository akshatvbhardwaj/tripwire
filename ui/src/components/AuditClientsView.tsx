import { useEffect, useState } from 'react';
import { AlertCircle, Download, FileCode, Laptop, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { AuditVerificationResult, DiscoveredClient } from '../types';
import { CopyButton, shortHash } from './Badges';

export function AuditClientsView() {
  const [verification, setVerification] = useState<AuditVerificationResult | null>(null);
  const [verifyError, setVerifyError] = useState<string | null>(null);
  const [clientError, setClientError] = useState<string | null>(null);
  const [verifying, setVerifying] = useState(false);
  const [clients, setClients] = useState<DiscoveredClient[]>([]);

  const loadClients = async () => {
    setClientError(null);
    try {
      const res = await fetch('/api/clients/discover');
      if (res.ok) {
        setClients((await res.json()) as DiscoveredClient[]);
      } else {
        setClientError(`Client discovery failed (HTTP ${res.status}).`);
      }
    } catch {
      setClientError('Could not reach Tripwire Hub to discover local AI clients.');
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
        setVerifyError(`Verification request failed (HTTP ${res.status}).`);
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

  return (
    <div className="space-y-5">
      <div>
        <h1 className="text-xl font-bold tracking-tight">Audit Ledger &amp; AI Client Setup</h1>
        <p className="text-xs text-[var(--tw-text-muted)] mt-0.5">
          Cryptographically hash-chained SQLite audit history and 1-command client wrapping.
        </p>
      </div>

      {/* Audit verification card */}
      <div className="glass-panel rounded-2xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            {verification?.valid ? (
              <div className="w-10 h-10 rounded-xl border tw-badge-emerald flex items-center justify-center shrink-0">
                <ShieldCheck className="w-5 h-5" />
              </div>
            ) : (
              <div className="w-10 h-10 rounded-xl border tw-badge-crimson flex items-center justify-center shrink-0">
                <ShieldAlert className="w-5 h-5" />
              </div>
            )}
            <div className="min-w-0">
              <div className="text-sm font-bold">
                {verifyError
                  ? 'Audit Chain Verification Unavailable'
                  : verification
                  ? verification.valid
                    ? 'SHA-256 Hash Chain VERIFIED INTACT'
                    : `TAMPER DETECTED at Entry #${verification.brokenAtSeq}`
                  : 'Checking Audit Chain…'}
              </div>
              <div className="text-xs text-[var(--tw-text-muted)] font-mono tabular-nums truncate">
                {verifyError
                  ? verifyError
                  : verification
                  ? `${verification.totalEntries} entries · Latest: ${shortHash(verification.latestHash, 24)}`
                  : 'Calculating cryptographic digest…'}
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={verifying}
              onClick={() => void runVerify()}
              className="tw-btn tw-badge-emerald inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold border disabled:opacity-50"
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              {verifying ? 'Verifying…' : 'Verify SHA-256 Chain'}
            </button>
            <a
              href="/api/audit/export?format=json"
              className="tw-btn tw-btn-ghost inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold"
            >
              <Download className="w-3.5 h-3.5" /> Export JSON
            </a>
            <a
              href="/api/audit/export?format=html"
              className="tw-btn tw-badge-cyan inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl text-xs font-semibold border"
            >
              <FileCode className="w-3.5 h-3.5" /> HTML Report
            </a>
          </div>
        </div>
      </div>

      {clientError && (
        <div role="alert" className="rounded-xl border tw-badge-crimson px-4 py-2.5 text-xs flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{clientError}</span>
        </div>
      )}

      {/* Auto-detected AI clients */}
      <div className="glass-panel rounded-2xl overflow-hidden">
        <div className="px-4 py-3 border-b border-[var(--tw-border)] bg-[var(--tw-surface-2)] flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-[11px] font-bold uppercase tracking-wider text-[var(--tw-text-muted)]">
            <Laptop className="w-4 h-4 text-[var(--tw-cyan)]" />
            Detected AI Coding Clients
          </div>
          <span className="text-[11px] text-[var(--tw-text-dim)] tabular-nums">
            {clients.filter((c) => c.exists).length} config(s) detected locally
          </span>
        </div>

        <div className="divide-y divide-[var(--tw-border)]">
          {clients.length === 0 ? (
            <div className="px-4 py-8 text-center text-xs text-[var(--tw-text-dim)]">
              No AI client profiles reported yet.
            </div>
          ) : (
            clients.map((c) => {
              const cmd = `npx @akshatvbhardwaj/tripwire wrap ${c.id}`;
              return (
                <div
                  key={c.id}
                  className="px-4 py-3.5 flex flex-wrap items-center justify-between gap-3 text-xs hover:bg-[var(--tw-surface-hover)] transition-colors"
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-semibold text-sm">{c.name}</span>
                      {c.exists ? (
                        <span className="px-2 py-0.5 rounded-full text-[10px] font-bold border tw-badge-emerald tabular-nums">
                          {c.servers.length} server{c.servers.length === 1 ? '' : 's'}
                        </span>
                      ) : (
                        <span className="px-2 py-0.5 rounded-full text-[10px] bg-[var(--tw-code-bg)] border border-[var(--tw-border)] text-[var(--tw-text-dim)]">
                          Not detected
                        </span>
                      )}
                      {c.hasBackup && (
                        <span className="px-2 py-0.5 rounded-full text-[10px] border tw-badge-cyan">
                          Backup saved
                        </span>
                      )}
                    </div>
                    <code className="block text-[11px] text-[var(--tw-text-dim)] mt-0.5 truncate">
                      {c.configPath}
                    </code>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <code className="hidden md:block text-[11px] bg-[var(--tw-code-bg)] border border-[var(--tw-border)] rounded-lg px-2.5 py-1 text-[var(--tw-cyan-text)]">
                      {cmd}
                    </code>
                    <CopyButton text={cmd} label="Copy Command" onError={setClientError} />
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
}
