import { useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, Plus, Shield, Trash2, Webhook } from 'lucide-react';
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

function validateWebhookUrl(raw: string): string | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return 'Enter a valid URL (e.g. https://hooks.example.com/tripwire or http://127.0.0.1:8080/alert).';
  }

  const host = parsed.hostname.toLowerCase();
  const blockedHosts = new Set([
    '169.254.169.254',
    'metadata.google.internal',
    'metadata.goog',
    '0.0.0.0',
  ]);
  if (blockedHosts.has(host) || host.startsWith('169.254.')) {
    return 'Cloud metadata and unspecified hosts are blocked for SSRF protection.';
  }

  if (parsed.protocol === 'https:') {
    return null;
  }

  const isLoopback = host === '127.0.0.1' || host === 'localhost' || host === '[::1]' || host === '::1';
  if (parsed.protocol === 'http:' && isLoopback) {
    return null;
  }

  return 'Webhook URL must use https:// (or loopback http://127.0.0.1, http://localhost, http://[::1]).';
}

export function PolicyView({ policy, onSave }: PolicyViewProps) {
  const [newPath, setNewPath] = useState('');
  const [ruleServer, setRuleServer] = useState('*');
  const [ruleTool, setRuleTool] = useState('');
  const [ruleAction, setRuleAction] = useState<RuleAction>('ask');
  const [webhookInput, setWebhookInput] = useState(policy.webhookUrl ?? '');
  const [webhookError, setWebhookError] = useState<string | null>(null);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [savedNotice, setSavedNotice] = useState(false);

  useEffect(() => {
    setWebhookInput(policy.webhookUrl ?? '');
  }, [policy.webhookUrl]);

  const commit = async (patch: Partial<PolicyConfig>): Promise<boolean> => {
    setSaveError(null);
    try {
      await onSave(patch);
      setSavedNotice(true);
      window.setTimeout(() => setSavedNotice(false), 1800);
      return true;
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : 'Failed to update policy.');
      return false;
    }
  };

  const handleWebhookSave = async (e: React.FormEvent) => {
    e.preventDefault();
    const validationErr = validateWebhookUrl(webhookInput);
    if (validationErr) {
      setWebhookError(validationErr);
      return;
    }
    setWebhookError(null);
    const trimmed = webhookInput.trim();
    await commit({ webhookUrl: trimmed });
  };

  const sanitizeEnabled = policy.sanitizePromptInjection !== false;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h1 className="text-xl font-bold tracking-tight">Firewall Policy Rules</h1>
          <p className="text-xs text-[var(--tw-text-muted)] mt-0.5">
            Changes apply immediately to all connected stdio and HTTP MCP proxies.
          </p>
        </div>
        {savedNotice && (
          <span
            role="status"
            className="inline-flex items-center gap-1.5 text-xs font-semibold border tw-badge-emerald rounded-full px-3 py-1"
          >
            <CheckCircle2 className="w-3.5 h-3.5" /> Policy Saved Live
          </span>
        )}
      </div>

      {saveError && (
        <div role="alert" className="rounded-xl border tw-badge-crimson px-4 py-2.5 text-xs flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{saveError}</span>
        </div>
      )}

      {/* Mode cards */}
      <div className="grid gap-3 md:grid-cols-3">
        {MODES.map((m) => {
          const active = policy.mode === m.id;
          return (
            <button
              key={m.id}
              type="button"
              onClick={() => void commit({ mode: m.id })}
              className={`tw-btn text-left rounded-2xl p-4 border transition-all ${
                active
                  ? 'tw-badge-cyan shadow-[0_0_28px_rgba(34,211,238,0.12)]'
                  : 'glass-panel hover:border-[var(--tw-border-strong)] text-[var(--tw-text)]'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-bold text-sm flex items-center gap-1.5 text-[var(--tw-text)]">
                  <Shield className={`w-4 h-4 ${active ? 'text-[var(--tw-cyan)]' : 'text-[var(--tw-text-dim)]'}`} />
                  {m.title}
                </span>
                <span
                  className={`text-[10px] font-semibold uppercase tracking-wider px-2 py-0.5 rounded-full border ${
                    active
                      ? 'tw-badge-cyan'
                      : 'bg-[var(--tw-code-bg)] border-[var(--tw-border)] text-[var(--tw-text-dim)]'
                  }`}
                >
                  {m.badge}
                </span>
              </div>
              <p className="text-xs text-[var(--tw-text-muted)] mt-2 leading-relaxed">{m.subtitle}</p>
            </button>
          );
        })}
      </div>

      {/* Guard toggles */}
      <div className="glass-panel rounded-2xl p-4 sm:p-5 space-y-3">
        <h2 className="text-[11px] font-bold uppercase tracking-wider text-[var(--tw-text-muted)]">
          Deterministic Protection Modules
        </h2>
        <div className="grid gap-3 sm:grid-cols-2">
          {[
            {
              key: 'dlpRedaction' as const,
              title: 'DLP Secret Auto-Redaction',
              desc: 'Masks AWS, OpenAI, Gemini, Stripe, GitHub, JWT, and PEM keys before reaching the model.',
              checked: policy.dlpRedaction,
            },
            {
              key: 'autoQuarantineRugPulls' as const,
              title: 'Auto-Quarantine Rug-Pulls',
              desc: 'Blocks upstream tools when their SHA-256 description or schema fingerprint mutates.',
              checked: policy.autoQuarantineRugPulls,
            },
            {
              key: 'blockPromptInjection' as const,
              title: 'Indirect Prompt-Injection Flagging',
              desc: 'Detects instruction overrides, Unicode smuggling, and Cyrillic homoglyphs in tool responses.',
              checked: policy.blockPromptInjection,
            },
            {
              key: 'sanitizePromptInjection' as const,
              title: 'Sanitize Prompt-Injection Boundaries',
              desc: 'Wraps flagged responses in untrusted-data boundaries and neutralizes directive XML/HTML tags.',
              checked: sanitizeEnabled,
            },
            {
              key: 'blockOnCritical' as const,
              title: 'Auto-Block Critical Threats',
              desc: 'Reject critical findings automatically instead of pausing for manual breakpoint review.',
              checked: policy.blockOnCritical,
            },
          ].map((item) => (
            <label
              key={item.key}
              className="panel-elevated rounded-xl p-3.5 flex items-start justify-between gap-3 cursor-pointer hover:border-[var(--tw-border-strong)] transition-colors"
            >
              <div className="min-w-0">
                <div className="text-xs font-semibold text-[var(--tw-text)]">{item.title}</div>
                <div className="text-[11px] text-[var(--tw-text-muted)] mt-0.5 leading-relaxed">
                  {item.desc}
                </div>
              </div>
              <input
                type="checkbox"
                checked={item.checked}
                onChange={(e) => void commit({ [item.key]: e.target.checked })}
                className="tw-switch mt-0.5"
              />
            </label>
          ))}
        </div>
      </div>

      {/* Webhook Alerts */}
      <div className="glass-panel rounded-2xl p-4 sm:p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-[11px] font-bold uppercase tracking-wider text-[var(--tw-text-muted)] flex items-center gap-1.5">
            <Webhook className="w-3.5 h-3.5 text-[var(--tw-cyan)]" />
            Security Alert Webhook (Optional)
          </h2>
          <span className="text-[10px] font-mono text-[var(--tw-text-dim)]">
            HTTPS or loopback HTTP only · 3s timeout
          </span>
        </div>
        <form onSubmit={(e) => void handleWebhookSave(e)} className="flex flex-col sm:flex-row gap-2">
          <input
            type="text"
            inputMode="url"
            aria-label="Alert webhook URL"
            value={webhookInput}
            onChange={(e) => {
              setWebhookInput(e.target.value);
              if (webhookError) setWebhookError(validateWebhookUrl(e.target.value));
            }}
            placeholder="https://hooks.slack.com/services/... or http://127.0.0.1:8080/hook"
            className="tw-input flex-1 text-xs font-mono rounded-xl px-3 py-2"
            aria-invalid={Boolean(webhookError)}
          />
          <div className="flex gap-2">
            <button
              type="submit"
              className="tw-btn px-3.5 py-2 rounded-xl text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white border border-cyan-300/30"
            >
              Save Webhook
            </button>
            {(policy.webhookUrl || webhookInput) && (
              <button
                type="button"
                onClick={() => {
                  setWebhookInput('');
                  setWebhookError(null);
                  void commit({ webhookUrl: '' });
                }}
                className="tw-btn tw-btn-ghost px-3 py-2 rounded-xl text-xs font-medium"
              >
                Clear
              </button>
            )}
          </div>
        </form>
        {webhookError ? (
          <p role="alert" className="text-xs text-[var(--tw-crimson-text)] flex items-center gap-1.5">
            <AlertCircle className="w-3.5 h-3.5 shrink-0" />
            {webhookError}
          </p>
        ) : (
          <p className="text-[11px] text-[var(--tw-text-dim)]">
            Dispatches non-blocking JSON alerts on critical findings and rug-pull detections. Cloud metadata endpoints (e.g. 169.254.169.254) are rejected.
          </p>
        )}
      </div>

      {/* Protected paths */}
      <div className="glass-panel rounded-2xl p-4 sm:p-5 space-y-3">
        <h2 className="text-[11px] font-bold uppercase tracking-wider text-[var(--tw-text-muted)]">
          Protected File Paths
        </h2>
        <div className="flex flex-wrap gap-1.5">
          {policy.protectedPaths.map((p) => (
            <span
              key={p}
              className="inline-flex items-center gap-1.5 text-xs font-mono px-2.5 py-1 rounded-full bg-[var(--tw-code-bg)] border border-[var(--tw-border-strong)]"
            >
              {p}
              <button
                type="button"
                aria-label={`Remove protected path ${p}`}
                onClick={() =>
                  void commit({ protectedPaths: policy.protectedPaths.filter((x) => x !== p) })
                }
                className="text-[var(--tw-text-dim)] hover:text-[var(--tw-crimson-text)] transition-colors"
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
          className="flex flex-col sm:flex-row gap-2"
        >
          <input
            type="text"
            value={newPath}
            onChange={(e) => setNewPath(e.target.value)}
            placeholder="Add path pattern (e.g. secrets.json, *.pem)"
            className="tw-input flex-1 text-xs font-mono rounded-xl px-3 py-2"
          />
          <button
            type="submit"
            className="tw-btn inline-flex items-center justify-center gap-1 px-3.5 py-2 rounded-xl text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white border border-cyan-300/30"
          >
            <Plus className="w-3.5 h-3.5" /> Add Path
          </button>
        </form>
      </div>

      {/* Explicit rules table */}
      <div className="glass-panel rounded-2xl p-4 sm:p-5 space-y-3">
        <h2 className="text-[11px] font-bold uppercase tracking-wider text-[var(--tw-text-muted)]">
          Explicit Tool Rules (Precedence: Block → Ask → Allow)
        </h2>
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
            className="tw-input text-xs font-mono rounded-xl px-3 py-2"
          />
          <input
            type="text"
            aria-label="Rule tool pattern"
            value={ruleTool}
            onChange={(e) => setRuleTool(e.target.value)}
            placeholder="Tool name or prefix* (e.g. git_*)"
            className="tw-input text-xs font-mono rounded-xl px-3 py-2"
          />
          <select
            aria-label="Rule action"
            value={ruleAction}
            onChange={(e) => setRuleAction(e.target.value as RuleAction)}
            className="tw-input text-xs rounded-xl px-2.5 py-2"
          >
            <option value="block">Block</option>
            <option value="ask">Ask Me</option>
            <option value="allow">Allow</option>
          </select>
          <button
            type="submit"
            className="tw-btn inline-flex items-center justify-center gap-1 px-3.5 py-2 rounded-xl text-xs font-semibold bg-cyan-600 hover:bg-cyan-500 text-white border border-cyan-300/30"
          >
            <Plus className="w-3.5 h-3.5" /> Add Rule
          </button>
        </form>

        {policy.rules.length === 0 ? (
          <p className="text-xs text-[var(--tw-text-dim)] py-2">
            No custom tool rules yet. Built-in <strong>{policy.mode}</strong> mode defaults are active.
          </p>
        ) : (
          <div className="divide-y divide-[var(--tw-border)] border border-[var(--tw-border)] rounded-xl overflow-hidden bg-[var(--tw-code-bg)]">
            {policy.rules.map((r) => (
              <div key={r.id} className="px-3.5 py-2.5 flex items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2 font-mono min-w-0 truncate">
                  <span className="text-[var(--tw-cyan-text)]">{r.server}</span>
                  <span className="text-[var(--tw-text-dim)]">/</span>
                  <span className="font-semibold truncate">{r.tool}</span>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <span
                    className={`px-2 py-0.5 rounded-full text-[10px] font-bold uppercase border ${
                      r.action === 'block'
                        ? 'tw-badge-crimson'
                        : r.action === 'ask'
                        ? 'tw-badge-amber'
                        : 'tw-badge-emerald'
                    }`}
                  >
                    {r.action}
                  </span>
                  <button
                    type="button"
                    aria-label={`Delete rule ${r.tool}`}
                    onClick={() => void commit({ rules: policy.rules.filter((x) => x.id !== r.id) })}
                    className="p-1 text-[var(--tw-text-dim)] hover:text-[var(--tw-crimson-text)] transition-colors"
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
