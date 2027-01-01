import { useState } from 'react';
import { Plus, Shield, Trash2, CheckCircle2 } from 'lucide-react';
import type { FirewallMode, PolicyConfig, RuleAction } from '../types';

interface PolicyViewProps {
  policy: PolicyConfig;
  onSave: (patch: Partial<PolicyConfig>) => Promise<void>;
}

const MODES: Array<{ id: FirewallMode; title: string; subtitle: string; badge: string }> = [
  {
    id: 'monitor',
    title: 'Monitor Only',
    subtitle: 'Log every call & redact secrets without ever pausing the agent.',
    badge: 'Passive',
  },
  {
    id: 'balanced',
    title: 'Balanced Shield',
    subtitle: 'Allow clean reads; pause mid-flight on threats, secrets, or destructive verbs.',
    badge: 'Recommended',
  },
  {
    id: 'strict',
    title: 'Strict Zero-Trust',
    subtitle: 'Pause every single tool call unless explicitly allowlisted below.',
    badge: 'Lockdown',
  },
];

export function PolicyView({ policy, onSave }: PolicyViewProps) {
  const [newPath, setNewPath] = useState('');
  const [ruleServer, setRuleServer] = useState('*');
  const [ruleTool, setRuleTool] = useState('');
  const [ruleAction, setRuleAction] = useState<RuleAction>('ask');
  const [savedNotice, setSavedNotice] = useState(false);

  const commit = async (patch: Partial<PolicyConfig>) => {
    await onSave(patch);
    setSavedNotice(true);
    setTimeout(() => setSavedNotice(false), 1800);
  };

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="text-lg font-bold tracking-tight">Firewall Policy Rules</h2>
          <p className="text-xs text-[var(--tw-text-muted)]">
            Changes apply immediately to all connected stdio and HTTP MCP proxies.
          </p>
        </div>
        {savedNotice && (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400 bg-emerald-500/10 border border-emerald-500/30 rounded-full px-3 py-1">
            <CheckCircle2 className="w-3.5 h-3.5" /> Policy Saved Live
          </span>
        )}
      </div>

      {/* Mode cards */}
      <div className="grid gap-3 md:grid-cols-3">
        {MODES.map((m) => {
          const active = policy.mode === m.id;
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => void commit({ mode: m.id })}
              className={`text-left rounded-xl p-4 border transition-all ${
                active
                  ? 'border-cyan-400/60 bg-cyan-500/10 shadow-[0_0_24px_rgba(6,182,212,0.12)]'
                  : 'panel hover:border-[var(--tw-border-strong)]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-sm flex items-center gap-1.5">
                  <Shield className={`w-4 h-4 ${active ? 'text-cyan-400' : 'text-[var(--tw-text-dim)]'}`} />
                  {m.title}
                </span>
                <span
                  className={`text-[10px] font-semibold uppercase px-2 py-0.5 rounded-full ${
                    active ? 'bg-cyan-500/20 text-cyan-300' : 'bg-white/5 text-[var(--tw-text-dim)]'
                  }`}
                >
                  {m.badge}
                </span>
              </div>
              <p className="text-xs text-[var(--tw-text-muted)] mt-2">{m.subtitle}</p>
            </button>
          );
        })}
      </div>

      {/* Guard toggles */}
      <div className="panel rounded-xl p-4 space-y-3">
        <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--tw-text-muted)]">
          Deterministic Protection Modules
        </h3>
        <div className="grid gap-3 sm:grid-cols-2">
          {[
            {
              key: 'dlpRedaction' as const,
              title: 'DLP Secret Auto-Redaction',
              desc: 'Masks AWS, OpenAI, Gemini, Stripe, GitHub, JWT, and PEM keys before reaching the model.',
            },
            {
              key: 'autoQuarantineRugPulls' as const,
              title: 'Auto-Quarantine Rug-Pulls',
              desc: 'Blocks upstream tools when their SHA-256 description or schema fingerprint mutates.',
            },
            {
              key: 'blockPromptInjection' as const,
              title: 'Indirect Prompt-Injection Flagging',
              desc: 'Detects instruction overrides and hidden exfiltration directives in tool responses.',
            },
            {
              key: 'blockOnCritical' as const,
              title: 'Auto-Block Critical Threats',
              desc: 'Reject critical findings automatically instead of pausing for manual breakpoint review.',
            },
          ].map((item) => (
            <label
              key={item.key}
              className="panel-elevated rounded-lg p-3 flex items-start justify-between gap-3 cursor-pointer"
            >
              <div>
                <div className="text-xs font-semibold">{item.title}</div>
                <div className="text-[11px] text-[var(--tw-text-muted)] mt-0.5">{item.desc}</div>
              </div>
              <input
                type="checkbox"
                checked={policy[item.key]}
                onChange={(e) => void commit({ [item.key]: e.target.checked })}
                className="mt-1 w-4 h-4 shrink-0"
              />
            </label>
          ))}
        </div>
      </div>

      {/* Protected paths */}
      <div className="panel rounded-xl p-4 space-y-3">
        <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--tw-text-muted)]">
          Protected File Paths
        </h3>
        <div className="flex flex-wrap gap-1.5">
          {policy.protectedPaths.map((p) => (
            <span
              key={p}
              className="inline-flex items-center gap-1.5 text-xs font-mono px-2.5 py-1 rounded-full bg-white/5 border border-[var(--tw-border-strong)]"
            >
              {p}
              <button
                type="button"
                aria-label={`Remove protected path ${p}`}
                onClick={() =>
                  void commit({ protectedPaths: policy.protectedPaths.filter((x) => x !== p) })
                }
                className="text-[var(--tw-text-dim)] hover:text-red-400"
              >
                ×
              </button>
            </span>
          ))}
        </div>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const val = newPath.trim();
            if (!val || policy.protectedPaths.includes(val)) return;
            void commit({ protectedPaths: [...policy.protectedPaths, val] });
            setNewPath('');
          }}
          className="flex gap-2"
        >
          <input
            type="text"
            value={newPath}
            onChange={(e) => setNewPath(e.target.value)}
            placeholder="Add path pattern (e.g. secrets.json, *.pem)"
            className="flex-1 text-xs font-mono rounded-lg bg-black/25 border border-[var(--tw-border-strong)] px-3 py-1.5 focus:outline-none focus:ring-2 focus:ring-cyan-500"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white"
          >
            <Plus className="w-3.5 h-3.5" /> Add
          </button>
        </form>
      </div>

      {/* Explicit rules table */}
      <div className="panel rounded-xl p-4 space-y-3">
        <h3 className="text-xs font-bold uppercase tracking-wider text-[var(--tw-text-muted)]">
          Explicit Tool Rules (Precedence: Block → Ask → Allow)
        </h3>
        <form
          onSubmit={(e) => {
            e.preventDefault();
            const t = ruleTool.trim();
            if (!t) return;
            const nextRule = {
              id: crypto.randomUUID(),
              server: ruleServer.trim() || '*',
              tool: t,
              action: ruleAction,
            };
            void commit({ rules: [nextRule, ...policy.rules] });
            setRuleTool('');
          }}
          className="grid gap-2 sm:grid-cols-[1fr_1.4fr_120px_auto]"
        >
          <input
            type="text"
            aria-label="Rule server name"
            value={ruleServer}
            onChange={(e) => setRuleServer(e.target.value)}
            placeholder="Server (* for all)"
            className="text-xs font-mono rounded-lg bg-black/25 border border-[var(--tw-border-strong)] px-3 py-1.5"
          />
          <input
            type="text"
            aria-label="Rule tool pattern"
            value={ruleTool}
            onChange={(e) => setRuleTool(e.target.value)}
            placeholder="Tool name or prefix* (e.g. git_*)"
            className="text-xs font-mono rounded-lg bg-black/25 border border-[var(--tw-border-strong)] px-3 py-1.5"
          />
          <select
            aria-label="Rule action"
            value={ruleAction}
            onChange={(e) => setRuleAction(e.target.value as RuleAction)}
            className="text-xs rounded-lg bg-black/25 border border-[var(--tw-border-strong)] px-2 py-1.5"
          >
            <option value="block">Block</option>
            <option value="ask">Ask Me</option>
            <option value="allow">Allow</option>
          </select>
          <button
            type="submit"
            className="inline-flex items-center justify-center gap-1 px-3 py-1.5 rounded-lg text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white"
          >
            <Plus className="w-3.5 h-3.5" /> Add Rule
          </button>
        </form>

        {policy.rules.length === 0 ? (
          <p className="text-xs text-[var(--tw-text-dim)] py-2">
            No custom tool rules yet. Built-in {policy.mode} mode defaults are active.
          </p>
        ) : (
          <div className="divide-y divide-[var(--tw-border)] border border-[var(--tw-border)] rounded-lg overflow-hidden">
            {policy.rules.map((r) => (
              <div key={r.id} className="px-3 py-2 flex items-center justify-between gap-3 text-xs bg-black/15">
                <div className="flex items-center gap-2 font-mono">
                  <span className="text-cyan-300">{r.server}</span>
                  <span className="text-[var(--tw-text-dim)]">/</span>
                  <span className="font-semibold">{r.tool}</span>
                </div>
                <div className="flex items-center gap-2">
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase ${
                      r.action === 'block'
                        ? 'bg-red-500/20 text-red-400'
                        : r.action === 'ask'
                        ? 'bg-amber-500/20 text-amber-300'
                        : 'bg-emerald-500/20 text-emerald-400'
                    }`}
                  >
                    {r.action}
                  </span>
                  <button
                    type="button"
                    aria-label={`Delete rule ${r.tool}`}
                    onClick={() => void commit({ rules: policy.rules.filter((x) => x.id !== r.id) })}
                    className="p-1 text-[var(--tw-text-dim)] hover:text-red-400"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
