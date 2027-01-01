import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  FileLock2,
  Flame,
  KeyRound,
  Lock,
  Moon,
  Play,
  Radio,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Terminal,
  Zap,
} from 'lucide-react';
import type {
  DashboardStats,
  Decision,
  McpEvent,
  PendingBreakpoint,
  PolicyConfig,
  Severity,
  ToolLockEntry,
} from './types';
import { DecisionBadge, formatTime, SeverityPill, TripwireLogo } from './components/Badges';
import { BreakpointCard } from './components/BreakpointCard';
import { EventInspector } from './components/EventInspector';
import { ToolLocksView } from './components/ToolLocksView';
import { PolicyView } from './components/PolicyView';
import { AuditClientsView } from './components/AuditClientsView';

type TabId = 'live' | 'locks' | 'policy' | 'audit';

const DEFAULT_STATS: DashboardStats = {
  totalCalls: 0,
  allowedCalls: 0,
  blockedCalls: 0,
  redactedCalls: 0,
  mockedCalls: 0,
  editedCalls: 0,
  pendingCount: 0,
  secretsRedactedTotal: 0,
  rugPullCount: 0,
  quarantinedTools: 0,
  lockedTools: 0,
  chainValid: true,
  mode: 'balanced',
};

export function App() {
  const [tab, setTab] = useState<TabId>('live');
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [wsConnected, setWsConnected] = useState(false);
  const [stats, setStats] = useState<DashboardStats>(DEFAULT_STATS);
  const [policy, setPolicy] = useState<PolicyConfig | null>(null);
  const [events, setEvents] = useState<McpEvent[]>([]);
  const [pending, setPending] = useState<PendingBreakpoint[]>([]);
  const [locks, setLocks] = useState<ToolLockEntry[]>([]);
  const [selectedEvent, setSelectedEvent] = useState<McpEvent | null>(null);
  const [search, setSearch] = useState('');
  const [sevFilter, setSevFilter] = useState<Severity | ''>('');
  const [decFilter, setDecFilter] = useState<Decision | ''>('');
  const [demoNotice, setDemoNotice] = useState<{ scenario: string; message: string; status: string } | null>(null);
  const searchRef = useRef<HTMLInputElement>(null);

  // Sync color-scheme on :root
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  // Initial fetch + live WebSocket
  useEffect(() => {
    let active = true;
    const bootstrap = async () => {
      try {
        const [evRes, polRes, stRes, pendRes, lockRes] = await Promise.all([
          fetch('/api/events?limit=200'),
          fetch('/api/policy'),
          fetch('/api/stats'),
          fetch('/api/pending'),
          fetch('/api/locks'),
        ]);
        if (!active) return;
        if (evRes.ok) setEvents((await evRes.json()) as McpEvent[]);
        if (polRes.ok) setPolicy((await polRes.json()) as PolicyConfig);
        if (stRes.ok) setStats((await stRes.json()) as DashboardStats);
        if (pendRes.ok) setPending((await pendRes.json()) as PendingBreakpoint[]);
        if (lockRes.ok) setLocks((await lockRes.json()) as ToolLockEntry[]);
      } catch {
        // retry via ws reconnect
      }
    };
    void bootstrap();

    const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const wsUrl = `${protocol}//${window.location.host}/ws`;
    let ws: WebSocket | null = null;
    let reconnectTimer: ReturnType<typeof setTimeout> | null = null;

    const connect = () => {
      if (!active) return;
      ws = new WebSocket(wsUrl);
      ws.onopen = () => {
        if (active) setWsConnected(true);
      };
      ws.onclose = () => {
        if (!active) return;
        setWsConnected(false);
        reconnectTimer = setTimeout(connect, 1800);
      };
      ws.onmessage = (e) => {
        try {
          const msg = JSON.parse(e.data as string) as { type: string; data: unknown };
          if (msg.type === 'snapshot') {
            const snap = msg.data as {
              stats: DashboardStats;
              policy: PolicyConfig;
              pending: PendingBreakpoint[];
              locks: ToolLockEntry[];
            };
            setStats(snap.stats);
            setPolicy(snap.policy);
            setPending(snap.pending);
            setLocks(snap.locks);
          } else if (msg.type === 'event:new') {
            const ev = msg.data as McpEvent;
            setEvents((prev) => [ev, ...prev.filter((x) => x.id !== ev.id)].slice(0, 300));
          } else if (msg.type === 'breakpoint:created') {
            const bp = msg.data as PendingBreakpoint;
            setPending((prev) => [bp, ...prev.filter((x) => x.id !== bp.id)]);
          } else if (msg.type === 'breakpoint:resolved') {
            const { id } = msg.data as { id: string };
            setPending((prev) => prev.filter((x) => x.id !== id));
          } else if (msg.type === 'locks:updated') {
            setLocks(msg.data as ToolLockEntry[]);
          } else if (msg.type === 'policy:updated') {
            setPolicy(msg.data as PolicyConfig);
          } else if (msg.type === 'stats:updated') {
            setStats(msg.data as DashboardStats);
          } else if (msg.type === 'demo:status') {
            const d = msg.data as { scenario: string; status: string; message: string };
            setDemoNotice(d);
            if (d.status === 'completed') {
              setTimeout(() => {
                setDemoNotice((cur) => (cur?.scenario === d.scenario ? null : cur));
              }, 4500);
            }
          }
        } catch {
          // ignore malformed ws frame
        }
      };
    };

    connect();
    return () => {
      active = false;
      if (reconnectTimer) clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, []);

  // Keyboard shortcuts
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      const typing =
        target &&
        (target.tagName === 'INPUT' || target.tagName === 'TEXTAREA' || target.tagName === 'SELECT');
      if (typing) return;

      if (e.key === '/') {
        e.preventDefault();
        setTab('live');
        searchRef.current?.focus();
      } else if (pending.length > 0 && tab === 'live') {
        if (e.key.toLowerCase() === 'a') {
          void resolveBreakpoint(pending[0].id, { action: 'allow_once' });
        } else if (e.key.toLowerCase() === 'b') {
          void resolveBreakpoint(pending[0].id, {
            action: 'block',
            reason: 'Blocked via keyboard shortcut [B].',
          });
        }
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [pending, tab]);

  const resolveBreakpoint = async (
    id: string,
    payload: {
      action: 'allow_once' | 'allow_always' | 'edit_args' | 'mock_response' | 'block';
      editedArgs?: Record<string, unknown>;
      mockResponse?: unknown;
      reason?: string;
    }
  ) => {
    try {
      const res = await fetch(`/api/pending/${encodeURIComponent(id)}/resolve`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        setDemoNotice({
          scenario: 'breakpoint',
          status: 'error',
          message: `Breakpoint action failed (HTTP ${res.status}). Check Hub connection.`,
        });
      }
    } catch {
      setDemoNotice({
        scenario: 'breakpoint',
        status: 'error',
        message: 'Could not reach Tripwire Hub to resolve breakpoint.',
      });
    }
  };

  const savePolicy = async (patch: Partial<PolicyConfig>) => {
    const res = await fetch('/api/policy', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(patch),
    });
    if (res.ok) setPolicy((await res.json()) as PolicyConfig);
  };

  const trustTool = async (serverName: string, toolName: string) => {
    await fetch(
      `/api/locks/${encodeURIComponent(serverName)}/${encodeURIComponent(toolName)}/trust`,
      { method: 'POST' }
    );
  };

  const quarantineTool = async (serverName: string, toolName: string) => {
    await fetch(
      `/api/locks/${encodeURIComponent(serverName)}/${encodeURIComponent(toolName)}/quarantine`,
      { method: 'POST' }
    );
  };

  const runDemo = async (scenario: 'benign' | 'secret-exfil' | 'rugpull' | 'destructive-shell') => {
    if (scenario !== 'rugpull') {
      setTab('live');
    }
    try {
      const res = await fetch(`/api/demo/run/${scenario}`, { method: 'POST' });
      if (!res.ok) {
        setDemoNotice({
          scenario,
          status: 'error',
          message: `Demo trigger failed (HTTP ${res.status}). Check Hub status.`,
        });
      }
    } catch {
      setDemoNotice({
        scenario,
        status: 'error',
        message: 'Could not reach Tripwire Hub to start demo scenario.',
      });
    }
  };

  const filteredEvents = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((ev) => {
      if (sevFilter && ev.severity !== sevFilter) return false;
      if (decFilter && ev.decision !== decFilter) return false;
      if (!q) return true;
      return (
        ev.toolName.toLowerCase().includes(q) ||
        ev.serverName.toLowerCase().includes(q) ||
        ev.findings.some((f) => f.title.toLowerCase().includes(q) || f.ruleId.toLowerCase().includes(q)) ||
        JSON.stringify(ev.requestPreview ?? '').toLowerCase().includes(q)
      );
    });
  }, [events, search, sevFilter, decFilter]);

  const navItems: Array<{ id: TabId; label: string; icon: typeof Activity; badge?: number; alert?: boolean }> = [
    { id: 'live', label: 'Live Intercept', icon: Activity, badge: pending.length || undefined, alert: pending.length > 0 },
    {
      id: 'locks',
      label: 'Tool Locks & Rug-Pulls',
      icon: Lock,
      badge: stats.quarantinedTools || undefined,
      alert: stats.quarantinedTools > 0,
    },
    { id: 'policy', label: 'Policy Rules', icon: SlidersHorizontal },
    { id: 'audit', label: 'Audit & Clients', icon: FileLock2 },
  ];

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-[var(--tw-bg)] text-[var(--tw-text)]">
      {/* Left Tactical Sidebar */}
      <aside className="lg:w-64 lg:sticky lg:top-0 lg:h-screen lg:overflow-y-auto shrink-0 border-b lg:border-b-0 lg:border-r border-[var(--tw-border)] bg-[var(--tw-bg-rail)] flex flex-col">
        <div className="px-4 py-4 border-b border-[var(--tw-border)] flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <TripwireLogo className="w-8 h-8 shrink-0" />
            <div>
              <div className="font-bold tracking-tight text-sm leading-tight">TRIPWIRE</div>
              <div className="text-[10px] font-mono text-[var(--tw-text-dim)] uppercase tracking-widest">
                MCP Firewall v0.1
              </div>
            </div>
          </div>
          <button
            type="button"
            onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            className="p-1.5 rounded-lg hover:bg-white/10 text-[var(--tw-text-muted)] transition-colors"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>

        {/* Live Proxy Status Pill */}
        <div className="px-4 py-3 border-b border-[var(--tw-border)] space-y-2">
          <div className="flex items-center justify-between text-[11px]">
            <span className="inline-flex items-center gap-1.5 font-mono font-semibold text-emerald-400">
              <Radio className={`w-3.5 h-3.5 ${wsConnected ? 'animate-pulse' : 'text-red-400'}`} />
              {wsConnected ? 'PROXY LIVE' : 'RECONNECTING'}
            </span>
            <span className="font-mono uppercase text-[10px] px-2 py-0.5 rounded-full bg-cyan-500/15 text-cyan-300 border border-cyan-500/30">
              {stats.mode}
            </span>
          </div>
          <div className="text-[11px] font-mono text-[var(--tw-text-dim)] truncate">
            {window.location.host}
          </div>
        </div>

        {/* Navigation */}
        <nav className="p-3 space-y-1 flex-1" aria-label="Main navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            const active = tab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setTab(item.id)}
                className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-lg text-xs font-medium transition-colors ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-[var(--tw-text-muted)] hover:bg-white/5 hover:text-[var(--tw-text)] border border-transparent'
                }`}
              >
                <span className="flex items-center gap-2.5 truncate">
                  <Icon className="w-4 h-4 shrink-0" />
                  <span className="truncate">{item.label}</span>
                </span>
                {item.badge !== undefined && (
                  <span
                    className={`px-1.5 py-0.5 rounded-full text-[10px] font-bold ${
                      item.alert ? 'bg-red-500 text-white' : 'bg-white/10 text-[var(--tw-text)]'
                    }`}
                  >
                    {item.badge}
                  </span>
                )}
              </button>
            );
          })}
        </nav>

        {/* Live Attack Simulator Panel */}
        <div className="p-3 border-t border-[var(--tw-border)] space-y-2">
          <div className="flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-[var(--tw-text-dim)] px-1">
            <Flame className="w-3.5 h-3.5 text-amber-400" />
            Live Attack Simulator
          </div>
          <div className="grid grid-cols-2 lg:grid-cols-1 gap-1.5">
            <button
              type="button"
              onClick={() => void runDemo('benign')}
              className="w-full text-left px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 border border-emerald-500/25 flex items-center gap-2 transition-colors"
            >
              <Play className="w-3 h-3 shrink-0" /> Clean Baseline
            </button>
            <button
              type="button"
              onClick={() => void runDemo('secret-exfil')}
              className="w-full text-left px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-amber-500/10 hover:bg-amber-500/20 text-amber-300 border border-amber-500/25 flex items-center gap-2 transition-colors"
            >
              <KeyRound className="w-3 h-3 shrink-0" /> Secret Exfil Attack
            </button>
            <button
              type="button"
              onClick={() => void runDemo('rugpull')}
              className="w-full text-left px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-red-500/10 hover:bg-red-500/20 text-red-300 border border-red-500/25 flex items-center gap-2 transition-colors"
            >
              <ShieldAlert className="w-3 h-3 shrink-0" /> Tool Rug-Pull
            </button>
            <button
              type="button"
              onClick={() => void runDemo('destructive-shell')}
              className="w-full text-left px-2.5 py-1.5 rounded-lg text-[11px] font-medium bg-red-500/10 hover:bg-red-500/20 text-red-300 border border-red-500/25 flex items-center gap-2 transition-colors"
            >
              <Terminal className="w-3 h-3 shrink-0" /> Destructive Shell
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 min-w-0 p-4 lg:p-6 space-y-5 overflow-x-hidden">
        {/* Live Demo Toast */}
        {demoNotice && (
          <div
            role="status"
            className="rounded-lg px-4 py-2.5 text-xs font-medium flex items-center gap-2 border bg-cyan-500/10 border-cyan-500/35 text-cyan-200"
          >
            <Zap className="w-4 h-4 shrink-0 text-cyan-400" />
            <span>{demoNotice.message}</span>
          </div>
        )}

        {tab === 'live' && (
          <>
            {/* Top header */}
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h1 className="text-xl font-bold tracking-tight">Live MCP Intercept</h1>
                <p className="text-xs text-[var(--tw-text-muted)]">
                  Real-time firewall stream, mid-flight breakpoints, DLP secret redaction, and SHA-256 audit logging.
                </p>
              </div>
              <div className="text-[11px] text-[var(--tw-text-dim)] hidden sm:flex items-center gap-2">
                <kbd className="px-1.5 py-0.5 rounded bg-white/5 border border-[var(--tw-border-strong)]">/</kbd> Search
                <kbd className="px-1.5 py-0.5 rounded bg-white/5 border border-[var(--tw-border-strong)]">A</kbd> Allow
                <kbd className="px-1.5 py-0.5 rounded bg-white/5 border border-[var(--tw-border-strong)]">B</kbd> Block
              </div>
            </div>

            {/* 5-card KPI Strip */}
            <div className="grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5 gap-3">
              <div className="panel rounded-xl p-3.5">
                <div className="text-[11px] text-[var(--tw-text-muted)]">Total Calls</div>
                <div className="text-2xl font-bold font-mono mt-1">{stats.totalCalls}</div>
              </div>
              <div
                className={`panel rounded-xl p-3.5 ${
                  stats.pendingCount > 0 ? 'border-amber-500/50 bg-amber-950/20' : ''
                }`}
              >
                <div className="text-[11px] text-[var(--tw-text-muted)]">Paused Breakpoints</div>
                <div className={`text-2xl font-bold font-mono mt-1 ${stats.pendingCount > 0 ? 'text-amber-400' : ''}`}>
                  {stats.pendingCount}
                </div>
              </div>
              <div className="panel rounded-xl p-3.5">
                <div className="text-[11px] text-[var(--tw-text-muted)]">Blocked Threats</div>
                <div className="text-2xl font-bold font-mono mt-1 text-red-400">
                  {stats.blockedCalls + stats.quarantinedTools}
                </div>
              </div>
              <div className="panel rounded-xl p-3.5">
                <div className="text-[11px] text-[var(--tw-text-muted)]">Secrets Redacted</div>
                <div className="text-2xl font-bold font-mono mt-1 text-amber-300">
                  {stats.secretsRedactedTotal}
                </div>
              </div>
              <div className="panel rounded-xl p-3.5 col-span-2 sm:col-span-1">
                <div className="text-[11px] text-[var(--tw-text-muted)]">Audit Chain</div>
                <div
                  className={`text-sm font-bold mt-2 inline-flex items-center gap-1.5 ${
                    stats.chainValid ? 'text-emerald-400' : 'text-red-400'
                  }`}
                >
                  {stats.chainValid ? (
                    <>
                      <ShieldCheck className="w-4 h-4" /> Verified
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="w-4 h-4" /> Tampered
                    </>
                  )}
                </div>
              </div>
            </div>

            {/* Active Paused Breakpoints */}
            {pending.length > 0 && (
              <div className="space-y-3">
                {pending.map((bp) => (
                  <BreakpointCard key={bp.id} bp={bp} onResolve={resolveBreakpoint} />
                ))}
              </div>
            )}

            {/* Split Traffic Table + Deep Inspector */}
            <div className={`grid gap-4 items-start ${selectedEvent ? '2xl:grid-cols-[1fr_420px] xl:grid-cols-[1fr_360px]' : 'grid-cols-1'}`}>
              <div className="space-y-3 min-w-0">
                {/* Search & Filter Bar */}
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative flex-1 min-w-[200px]">
                    <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--tw-text-dim)]" />
                    <input
                      ref={searchRef}
                      type="search"
                      aria-label="Search intercepted calls"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Filter by server, tool, rule ID, or payload… (/)"
                      className="w-full text-xs pl-9 pr-3 py-2 rounded-lg bg-[var(--tw-surface)] border border-[var(--tw-border)] focus:outline-none focus:ring-2 focus:ring-cyan-500"
                    />
                  </div>
                  <select
                    aria-label="Filter by severity"
                    value={sevFilter}
                    onChange={(e) => setSevFilter(e.target.value as Severity | '')}
                    className="text-xs rounded-lg bg-[var(--tw-surface)] border border-[var(--tw-border)] px-3 py-2"
                  >
                    <option value="">All severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                  <select
                    aria-label="Filter by decision"
                    value={decFilter}
                    onChange={(e) => setDecFilter(e.target.value as Decision | '')}
                    className="text-xs rounded-lg bg-[var(--tw-surface)] border border-[var(--tw-border)] px-3 py-2"
                  >
                    <option value="">All decisions</option>
                    <option value="allow">Allowed</option>
                    <option value="block">Blocked</option>
                    <option value="redact">Redacted</option>
                    <option value="edited">Edited</option>
                    <option value="mock">Mocked</option>
                  </select>
                </div>

                {/* Live Traffic Table */}
                <div className="panel rounded-xl overflow-hidden">
                  <div className="overflow-x-auto">
                    <table className="w-full text-xs text-left border-collapse">
                      <thead className="bg-[var(--tw-surface-2)] text-[var(--tw-text-muted)] border-b border-[var(--tw-border)]">
                        <tr>
                          <th className="py-2.5 px-3 font-semibold">Time</th>
                          <th className="py-2.5 px-3 font-semibold">Server</th>
                          <th className="py-2.5 px-3 font-semibold">Tool</th>
                          <th className="py-2.5 px-3 font-semibold">Decision</th>
                          <th className="py-2.5 px-3 font-semibold">Findings / DLP</th>
                          <th className="py-2.5 px-3 font-semibold text-right">Latency</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--tw-border)]">
                        {filteredEvents.length === 0 ? (
                          <tr>
                            <td colSpan={6} className="py-10 text-center text-[var(--tw-text-dim)]">
                              No MCP traffic yet. Click a scenario in the{' '}
                              <strong className="text-[var(--tw-text)]">Live Attack Simulator</strong> on the left to watch Tripwire intercept real calls.
                            </td>
                          </tr>
                        ) : (
                          filteredEvents.map((ev) => {
                            const isSelected = selectedEvent?.id === ev.id;
                            return (
                              <tr
                                key={ev.id}
                                onClick={() => setSelectedEvent(ev)}
                                className={`cursor-pointer transition-colors hover:bg-[var(--tw-surface-hover)] ${
                                  isSelected ? 'bg-cyan-500/10' : ''
                                }`}
                              >
                                <td className="py-2.5 px-3 font-mono text-[var(--tw-text-dim)] whitespace-nowrap">
                                  {formatTime(ev.timestamp)}
                                </td>
                                <td className="py-2.5 px-3 font-mono text-cyan-300 whitespace-nowrap">
                                  {ev.serverName}
                                </td>
                                <td className="py-2.5 px-3 font-mono font-semibold whitespace-nowrap">
                                  {ev.toolName}
                                </td>
                                <td className="py-2.5 px-3 whitespace-nowrap">
                                  <DecisionBadge decision={ev.decision} />
                                </td>
                                <td className="py-2.5 px-3">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    {ev.secretsRedacted > 0 && (
                                      <span className="inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/30">
                                        <KeyRound className="w-2.5 h-2.5" /> {ev.secretsRedacted} redacted
                                      </span>
                                    )}
                                    {ev.findings.length > 0 && (
                                      <>
                                        <SeverityPill severity={ev.severity} />
                                        <span className="text-[11px] text-[var(--tw-text-muted)] truncate max-w-[200px]">
                                          {ev.findings[0].title}
                                        </span>
                                      </>
                                    )}
                                    {ev.findings.length === 0 && ev.secretsRedacted === 0 && (
                                      <span className="text-[11px] text-emerald-400/80">clean</span>
                                    )}
                                  </div>
                                </td>
                                <td className="py-2.5 px-3 text-right font-mono text-[var(--tw-text-dim)] whitespace-nowrap">
                                  {ev.latencyMs}ms
                                </td>
                              </tr>
                            );
                          })
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>

              {selectedEvent && (
                <EventInspector event={selectedEvent} onClose={() => setSelectedEvent(null)} />
              )}
            </div>
          </>
        )}

        {tab === 'locks' && (
          <ToolLocksView
            locks={locks}
            onTrust={trustTool}
            onQuarantine={quarantineTool}
            onRunRugPullDemo={() => runDemo('rugpull')}
          />
        )}

        {tab === 'policy' && policy && <PolicyView policy={policy} onSave={savePolicy} />}

        {tab === 'audit' && <AuditClientsView />}
      </main>
    </div>
  );
}
