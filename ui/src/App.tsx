import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  AlertCircle,
  FileLock2,
  Flame,
  KeyRound,
  Lock,
  Menu,
  Moon,
  Play,
  Radio,
  RotateCcw,
  ScanSearch,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Sun,
  Terminal,
  X,
  Zap,
} from 'lucide-react';
import type {
  DashboardStats,
  Decision,
  FirewallMode,
  McpEvent,
  PendingBreakpoint,
  PolicyConfig,
  Severity,
  ToolLockEntry,
} from './types';
import { DecisionBadge, formatTime, SeverityPill, TripwireLogo } from './components/Badges';
import { BreakpointCard } from './components/BreakpointCard';
import { EventInspector } from './components/EventInspector';
import { ScannerPlaygroundView } from './components/ScannerPlaygroundView';
import { ToolLocksView } from './components/ToolLocksView';
import { PolicyView } from './components/PolicyView';
import { AuditClientsView } from './components/AuditClientsView';

type TabId = 'live' | 'scanner' | 'locks' | 'policy' | 'audit';

interface NoticeState {
  scenario: string;
  message: string;
  status: 'running' | 'completed' | 'error' | 'info';
}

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

const MODE_OPTIONS: Array<{ id: FirewallMode; label: string }> = [
  { id: 'monitor', label: 'Monitor' },
  { id: 'balanced', label: 'Balanced' },
  { id: 'strict', label: 'Strict' },
];

function getInitialTheme(): 'dark' | 'light' {
  try {
    const saved = window.localStorage.getItem('tripwire-theme');
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore storage errors
  }
  return 'dark';
}

async function readErrorMessage(res: Response, fallback: string): Promise<string> {
  try {
    const body = (await res.json()) as { error?: string; message?: string };
    if (body?.error) return body.error;
    if (body?.message) return body.message;
  } catch {
    // ignore non-JSON body
  }
  return `${fallback} (HTTP ${res.status}).`;
}

export function App() {
  const [tab, setTab] = useState<TabId>('live');
  const [theme, setTheme] = useState<'dark' | 'light'>(getInitialTheme);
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
  const [notice, setNotice] = useState<NoticeState | null>(null);
  const [resettingDemo, setResettingDemo] = useState(false);
  const [switchingMode, setSwitchingMode] = useState(false);
  const [drawerOpen, setDrawerOpen] = useState(false);

  const searchRef = useRef<HTMLInputElement>(null);
  const drawerRef = useRef<HTMLDialogElement>(null);

  // Sync color-scheme & persist preference
  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
    try {
      window.localStorage.setItem('tripwire-theme', theme);
    } catch {
      // ignore storage errors
    }
  }, [theme]);

  // Sync native mobile navigation drawer dialog
  useEffect(() => {
    const dialog = drawerRef.current;
    if (!dialog) return;
    if (drawerOpen) {
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [drawerOpen]);

  // Light-dismiss fallback for drawer on browsers without closedby support
  useEffect(() => {
    const dialog = drawerRef.current;
    if (!dialog || 'closedBy' in HTMLDialogElement.prototype) return;

    let pressedOutside = false;
    const isOutside = (e: PointerEvent) => {
      const r = dialog.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    const onDown = (e: PointerEvent) => {
      pressedOutside = isOutside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && isOutside(e) && dialog.open) {
        dialog.close();
      }
    };
    dialog.addEventListener('pointerdown', onDown);
    dialog.addEventListener('pointerup', onUp);
    return () => {
      dialog.removeEventListener('pointerdown', onDown);
      dialog.removeEventListener('pointerup', onUp);
    };
  }, []);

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

        const failed = [evRes, polRes, stRes, pendRes, lockRes].find((r) => !r.ok);
        if (failed) {
          setNotice({
            scenario: 'bootstrap',
            status: 'error',
            message: `Initial telemetry sync returned HTTP ${failed.status}. Waiting for live reconnect.`,
          });
        }
      } catch {
        if (active) {
          setNotice({
            scenario: 'bootstrap',
            status: 'error',
            message: 'Unable to reach Tripwire Hub API. Retrying via WebSocket…',
          });
        }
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
            const d = msg.data as { scenario: string; status: 'running' | 'completed' | 'error'; message: string };
            setNotice(d);
            if (d.status === 'completed') {
              window.setTimeout(() => {
                setNotice((cur) => (cur?.scenario === d.scenario && cur.status === 'completed' ? null : cur));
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
      if (document.querySelector('dialog[open]')) return;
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

  const showError = (scenario: string, message: string) => {
    setNotice({ scenario, status: 'error', message });
  };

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
        showError('breakpoint', await readErrorMessage(res, 'Breakpoint action failed'));
      }
    } catch {
      showError('breakpoint', 'Could not reach Tripwire Hub to resolve breakpoint.');
    }
  };

  const savePolicy = async (patch: Partial<PolicyConfig>) => {
    const res = await fetch('/api/policy', {
      method: 'PUT',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify(patch),
    });
    if (!res.ok) {
      const msg = await readErrorMessage(res, 'Policy update failed');
      showError('policy', msg);
      throw new Error(msg);
    }
    const updated = (await res.json()) as PolicyConfig;
    setPolicy(updated);
    setStats((prev) => ({ ...prev, mode: updated.mode }));
  };

  const switchMode = async (mode: FirewallMode) => {
    if (switchingMode || (policy?.mode ?? stats.mode) === mode) return;
    setSwitchingMode(true);
    try {
      await savePolicy({ mode });
      setNotice({
        scenario: 'mode',
        status: 'info',
        message: `Firewall posture switched to ${mode.toUpperCase()} mode.`,
      });
      window.setTimeout(() => {
        setNotice((cur) => (cur?.scenario === 'mode' ? null : cur));
      }, 2800);
    } catch {
      // error notice already surfaced by savePolicy
    } finally {
      setSwitchingMode(false);
    }
  };

  const trustTool = async (serverName: string, toolName: string) => {
    try {
      const res = await fetch(
        `/api/locks/${encodeURIComponent(serverName)}/${encodeURIComponent(toolName)}/trust`,
        { method: 'POST' }
      );
      if (!res.ok) {
        showError('locks', await readErrorMessage(res, 'Failed to trust tool hash'));
      }
    } catch {
      showError('locks', 'Could not reach Tripwire Hub to trust tool.');
    }
  };

  const quarantineTool = async (serverName: string, toolName: string) => {
    try {
      const res = await fetch(
        `/api/locks/${encodeURIComponent(serverName)}/${encodeURIComponent(toolName)}/quarantine`,
        { method: 'POST' }
      );
      if (!res.ok) {
        showError('locks', await readErrorMessage(res, 'Failed to quarantine tool'));
      }
    } catch {
      showError('locks', 'Could not reach Tripwire Hub to quarantine tool.');
    }
  };

  const runDemo = async (scenario: 'benign' | 'secret-exfil' | 'rugpull' | 'destructive-shell') => {
    setDrawerOpen(false);
    if (scenario !== 'rugpull') {
      setTab('live');
    } else {
      setTab('locks');
    }
    try {
      const res = await fetch(`/api/demo/run/${scenario}`, { method: 'POST' });
      if (!res.ok) {
        showError(scenario, await readErrorMessage(res, 'Demo trigger failed'));
      }
    } catch {
      showError(scenario, 'Could not reach Tripwire Hub to start demo scenario.');
    }
  };

  const resetDemo = async () => {
    setResettingDemo(true);
    try {
      const res = await fetch('/api/demo/reset', { method: 'POST' });
      if (!res.ok) {
        showError('demo-reset', await readErrorMessage(res, 'Failed to reset demo state'));
        return;
      }
      // Refresh state immediately in addition to WS broadcasts
      const [pendRes, lockRes, stRes] = await Promise.all([
        fetch('/api/pending'),
        fetch('/api/locks'),
        fetch('/api/stats'),
      ]);
      if (pendRes.ok) setPending((await pendRes.json()) as PendingBreakpoint[]);
      if (lockRes.ok) setLocks((await lockRes.json()) as ToolLockEntry[]);
      if (stRes.ok) setStats((await stRes.json()) as DashboardStats);

      setNotice({
        scenario: 'demo-reset',
        status: 'info',
        message: 'Demo reset — pending breakpoints cleared and demo rug-pull locks removed (audit chain preserved).',
      });
      setDrawerOpen(false);
      window.setTimeout(() => {
        setNotice((cur) => (cur?.scenario === 'demo-reset' ? null : cur));
      }, 4000);
    } catch {
      showError('demo-reset', 'Could not reach Tripwire Hub to reset demo.');
    } finally {
      setResettingDemo(false);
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
        ev.findings.some(
          (f) => f.title.toLowerCase().includes(q) || f.ruleId.toLowerCase().includes(q)
        ) ||
        JSON.stringify(ev.requestPreview ?? '').toLowerCase().includes(q)
      );
    });
  }, [events, search, sevFilter, decFilter]);

  const activeMode: FirewallMode = policy?.mode ?? stats.mode;

  const navItems: Array<{
    id: TabId;
    label: string;
    icon: typeof Activity;
    badge?: number;
    alert?: boolean;
  }> = [
    {
      id: 'live',
      label: 'Live Intercept',
      icon: Activity,
      badge: pending.length || undefined,
      alert: pending.length > 0,
    },
    { id: 'scanner', label: 'Threat Scanner', icon: ScanSearch },
    {
      id: 'locks',
      label: 'Tool Locks',
      icon: Lock,
      badge: stats.quarantinedTools || undefined,
      alert: stats.quarantinedTools > 0,
    },
    { id: 'policy', label: 'Policy Rules', icon: SlidersHorizontal },
    { id: 'audit', label: 'Audit & Clients', icon: FileLock2 },
  ];

  const selectTab = (id: TabId) => {
    setTab(id);
    setDrawerOpen(false);
  };

  const renderSidebarBody = (inDrawer: boolean) => (
    <div className="flex flex-col h-full">
      {/* Brand header */}
      <div className="px-4 py-4 border-b border-[var(--tw-border)] flex items-center justify-between gap-2 shrink-0">
        <div className="flex items-center gap-2.5 min-w-0">
          <TripwireLogo className="w-8 h-8 shrink-0" />
          <div className="min-w-0">
            <div className="font-bold tracking-tight text-sm leading-tight">TRIPWIRE</div>
            <div className="text-[10px] font-mono text-[var(--tw-text-dim)] uppercase tracking-widest">
              MCP Firewall v0.2
            </div>
          </div>
        </div>
        {inDrawer ? (
          <form method="dialog">
            <button
              type="submit"
              aria-label="Close navigation menu"
              autoFocus
              className="tw-btn tw-btn-ghost p-1.5 rounded-lg text-[var(--tw-text-muted)] hover:text-[var(--tw-text)]"
            >
              <X className="w-4 h-4" />
            </button>
          </form>
        ) : (
          <button
            type="button"
            onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            className="tw-btn tw-btn-ghost p-1.5 rounded-lg text-[var(--tw-text-muted)] hover:text-[var(--tw-text)]"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        )}
      </div>

      {/* Live Proxy Status */}
      <div className="px-4 py-3 border-b border-[var(--tw-border)] space-y-1.5 shrink-0">
        <div className="flex items-center justify-between text-[11px]">
          <span
            className={`inline-flex items-center gap-1.5 font-mono font-semibold ${
              wsConnected ? 'text-[var(--tw-emerald-text)]' : 'text-[var(--tw-crimson-text)]'
            }`}
          >
            <Radio className={`w-3.5 h-3.5 ${wsConnected ? 'live-dot-pulse' : ''}`} />
            {wsConnected ? 'PROXY LIVE' : 'RECONNECTING'}
          </span>
          <span className="font-mono uppercase text-[10px] px-2 py-0.5 rounded-full border tw-badge-cyan">
            {activeMode}
          </span>
        </div>
        <div className="text-[11px] font-mono text-[var(--tw-text-dim)] truncate">
          {window.location.host}
        </div>
      </div>

      {/* Navigation */}
      <nav className="p-3 space-y-1 flex-1 overflow-y-auto" aria-label={inDrawer ? 'Mobile navigation' : 'Main navigation'}>
        {navItems.map((item) => {
          const Icon = item.icon;
          const active = tab === item.id;
          return (
            <button
              key={item.id}
              type="button"
              aria-current={active ? 'page' : undefined}
              onClick={() => selectTab(item.id)}
              className={`tw-btn w-full flex items-center justify-between gap-2 px-3 py-2.5 rounded-xl text-xs font-medium border ${
                active
                  ? 'tw-badge-cyan font-semibold'
                  : 'border-transparent text-[var(--tw-text-muted)] hover:bg-[var(--tw-btn-bg)] hover:text-[var(--tw-text)] shadow-none'
              }`}
            >
              <span className="flex items-center gap-2.5 truncate">
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </span>
              {item.badge !== undefined && (
                <span
                  className={`px-1.5 py-0.5 rounded-full text-[10px] font-bold tabular-nums ${
                    item.alert
                      ? 'bg-red-500 text-white'
                      : 'bg-[var(--tw-code-bg)] text-[var(--tw-text)] border border-[var(--tw-border)]'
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
      <div className="p-3 border-t border-[var(--tw-border)] space-y-2 shrink-0 bg-[var(--tw-code-bg)]">
        <div className="flex items-center justify-between px-1">
          <span className="flex items-center gap-1.5 text-[10px] font-bold uppercase tracking-wider text-[var(--tw-text-dim)]">
            <Flame className="w-3.5 h-3.5 text-[var(--tw-amber)]" />
            Live Attack Simulator
          </span>
        </div>
        <div className="grid grid-cols-1 gap-1.5">
          <button
            type="button"
            onClick={() => void runDemo('benign')}
            className="tw-btn tw-badge-emerald w-full text-left px-2.5 py-1.5 rounded-lg text-[11px] font-medium border flex items-center gap-2 hover:brightness-110"
          >
            <Play className="w-3 h-3 shrink-0" /> Clean Baseline
          </button>
          <button
            type="button"
            onClick={() => void runDemo('secret-exfil')}
            className="tw-btn tw-badge-amber w-full text-left px-2.5 py-1.5 rounded-lg text-[11px] font-medium border flex items-center gap-2 hover:brightness-110"
          >
            <KeyRound className="w-3 h-3 shrink-0" /> Secret Exfil Attack
          </button>
          <button
            type="button"
            onClick={() => void runDemo('rugpull')}
            className="tw-btn tw-badge-crimson w-full text-left px-2.5 py-1.5 rounded-lg text-[11px] font-medium border flex items-center gap-2 hover:brightness-110"
          >
            <ShieldAlert className="w-3 h-3 shrink-0" /> Tool Rug-Pull
          </button>
          <button
            type="button"
            onClick={() => void runDemo('destructive-shell')}
            className="tw-btn tw-badge-crimson w-full text-left px-2.5 py-1.5 rounded-lg text-[11px] font-medium border flex items-center gap-2 hover:brightness-110"
          >
            <Terminal className="w-3 h-3 shrink-0" /> Destructive Shell
          </button>
          <button
            type="button"
            disabled={resettingDemo}
            onClick={() => void resetDemo()}
            className="tw-btn tw-btn-ghost w-full text-left px-2.5 py-1.5 rounded-lg text-[11px] font-medium flex items-center gap-2 mt-0.5 disabled:opacity-50"
          >
            <RotateCcw className="w-3 h-3 shrink-0 text-[var(--tw-text-muted)]" />
            {resettingDemo ? 'Resetting…' : 'Reset Demo'}
          </button>
        </div>
      </div>
    </div>
  );

  return (
    <div className="min-h-[100svh] flex flex-col lg:flex-row text-[var(--tw-text)]">
      {/* Compact Mobile / Tablet Sticky Header (< lg) */}
      <header className="lg:hidden sticky top-0 z-30 glass-header-mobile px-3 py-2.5 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 min-w-0">
          <button
            type="button"
            onClick={() => setDrawerOpen(true)}
            aria-label="Open navigation menu"
            aria-expanded={drawerOpen}
            aria-controls="mobile-nav-drawer"
            className="tw-btn tw-btn-ghost p-2 rounded-xl text-[var(--tw-text)] shrink-0"
          >
            <Menu className="w-4 h-4" />
          </button>
          <TripwireLogo className="w-7 h-7 shrink-0" />
          <div className="min-w-0">
            <div className="font-bold text-xs tracking-tight leading-none">TRIPWIRE</div>
            <div className="flex items-center gap-1.5 mt-1 text-[10px] font-mono">
              <span
                className={`w-1.5 h-1.5 rounded-full ${
                  wsConnected ? 'bg-[var(--tw-emerald)] live-dot-pulse' : 'bg-[var(--tw-crimson)]'
                }`}
                aria-hidden="true"
              />
              <span className="text-[var(--tw-text-dim)] uppercase truncate">
                {wsConnected ? 'LIVE' : 'OFFLINE'} · {activeMode}
              </span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-1.5 shrink-0">
          {pending.length > 0 && (
            <button
              type="button"
              onClick={() => setTab('live')}
              className="px-2 py-1 rounded-full text-[10px] font-bold bg-red-500 text-white tabular-nums"
            >
              {pending.length} paused
            </button>
          )}
          <button
            type="button"
            onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            className="tw-btn tw-btn-ghost p-2 rounded-xl text-[var(--tw-text-muted)] hover:text-[var(--tw-text)]"
          >
            {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
          </button>
        </div>
      </header>

      {/* Slide-out Mobile / Tablet Glass Navigation Drawer (<dialog>) */}
      <dialog
        id="mobile-nav-drawer"
        ref={drawerRef}
        aria-label="Navigation drawer"
        className="nav-drawer-dialog"
        {...({ closedby: 'any' } as Record<string, string>)}
        onClose={() => {
          if (drawerRef.current) drawerRef.current.returnValue = '';
          setDrawerOpen(false);
        }}
      >
        {renderSidebarBody(true)}
      </dialog>

      {/* Desktop Left Tactical Glass Sidebar (lg+) */}
      <aside className="hidden lg:flex lg:flex-col lg:w-64 lg:sticky lg:top-0 lg:h-[100svh] shrink-0 border-r border-[var(--tw-border)] glass-rail">
        {renderSidebarBody(false)}
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 min-w-0 p-4 sm:p-5 lg:p-6 space-y-5 overflow-x-clip">
        {/* Global Top Bar — Mode Switcher + Status */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="min-w-0">
            {tab === 'live' ? (
              <>
                <h1 className="text-xl sm:text-2xl font-bold tracking-tight leading-tight">
                  Live MCP Intercept
                </h1>
                <p className="text-xs text-[var(--tw-text-muted)] mt-0.5">
                  Real-time firewall stream, mid-flight breakpoints, DLP secret redaction, and SHA-256 audit logging.
                </p>
              </>
            ) : (
              <div className="flex items-center gap-2 text-xs text-[var(--tw-text-dim)] font-mono">
                <span
                  className={`w-1.5 h-1.5 rounded-full ${
                    wsConnected ? 'bg-[var(--tw-emerald)]' : 'bg-[var(--tw-crimson)]'
                  }`}
                />
                <span>{wsConnected ? 'Connected to Tripwire Hub' : 'Reconnecting…'}</span>
              </div>
            )}
          </div>

          {/* Tactile Segmented Glass Mode Switcher */}
          <div className="flex flex-wrap items-center gap-3 shrink-0">
            {tab === 'live' && (
              <div className="text-[11px] text-[var(--tw-text-dim)] hidden xl:flex items-center gap-1.5">
                <kbd className="px-1.5 py-0.5 rounded-md bg-[var(--tw-code-bg)] border border-[var(--tw-border-strong)] font-mono">/</kbd>
                <span className="mr-1.5">Search</span>
                <kbd className="px-1.5 py-0.5 rounded-md bg-[var(--tw-code-bg)] border border-[var(--tw-border-strong)] font-mono">A</kbd>
                <span className="mr-1.5">Allow</span>
                <kbd className="px-1.5 py-0.5 rounded-md bg-[var(--tw-code-bg)] border border-[var(--tw-border-strong)] font-mono">B</kbd>
                <span>Block</span>
              </div>
            )}
            <div
              role="radiogroup"
              aria-label="Firewall mode switcher"
              className="segmented-track inline-flex items-center p-1 rounded-xl gap-0.5"
            >
              {MODE_OPTIONS.map((m) => {
                const active = activeMode === m.id;
                return (
                  <button
                    key={m.id}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    disabled={switchingMode}
                    onClick={() => void switchMode(m.id)}
                    className={`px-3 py-1.5 rounded-lg text-[11px] font-semibold transition-all whitespace-nowrap disabled:opacity-60 ${
                      active
                        ? m.id === 'strict'
                          ? 'tw-badge-crimson border'
                          : m.id === 'balanced'
                          ? 'tw-badge-cyan border'
                          : 'segmented-pill-active'
                        : 'text-[var(--tw-text-muted)] hover:text-[var(--tw-text)] border border-transparent'
                    }`}
                  >
                    {m.label}
                  </button>
                );
              })}
            </div>
          </div>
        </div>

        {/* Toast / Status / Error Banner */}
        {notice && (
          <div
            role={notice.status === 'error' ? 'alert' : 'status'}
            className={`rounded-xl px-4 py-2.5 text-xs font-medium flex items-center justify-between gap-3 border ${
              notice.status === 'error'
                ? 'tw-badge-crimson'
                : notice.status === 'info'
                ? 'tw-badge-emerald'
                : 'tw-badge-cyan'
            }`}
          >
            <span className="flex items-center gap-2 min-w-0">
              {notice.status === 'error' ? (
                <AlertCircle className="w-4 h-4 shrink-0" />
              ) : (
                <Zap className="w-4 h-4 shrink-0" />
              )}
              <span>{notice.message}</span>
            </span>
            <button
              type="button"
              onClick={() => setNotice(null)}
              aria-label="Dismiss notification"
              className="p-1 rounded-md hover:bg-black/15 shrink-0"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        )}

        {tab === 'live' && (
          <>
            {/* Unified Glass Telemetry Strip (replaces 5 equal KPI boxes) */}
            <section
              aria-label="Live firewall telemetry"
              className="glass-panel rounded-2xl overflow-hidden grid grid-cols-2 sm:grid-cols-3 xl:grid-cols-5"
            >
              <div className="px-4 py-3.5 border-r border-b xl:border-b-0 border-[var(--tw-border)]">
                <div className="flex items-center gap-1.5 text-[11px] text-[var(--tw-text-muted)]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[var(--tw-text-dim)]" aria-hidden="true" />
                  Total Calls
                </div>
                <div className="text-2xl font-bold font-mono tabular-nums mt-1 tracking-tight">
                  {stats.totalCalls}
                </div>
              </div>

              <div
                className="px-4 py-3.5 border-b sm:border-r xl:border-b-0 border-[var(--tw-border)]"
                style={
                  stats.pendingCount > 0
                    ? { background: 'color-mix(in srgb, var(--tw-amber) 10%, transparent)' }
                    : undefined
                }
              >
                <div className="flex items-center gap-1.5 text-[11px] text-[var(--tw-text-muted)]">
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      stats.pendingCount > 0
                        ? 'bg-[var(--tw-amber)] live-dot-pulse'
                        : 'bg-[var(--tw-text-dim)]'
                    }`}
                    aria-hidden="true"
                  />
                  Paused
                </div>
                <div
                  className={`text-2xl font-bold font-mono tabular-nums mt-1 tracking-tight ${
                    stats.pendingCount > 0 ? 'text-[var(--tw-amber-text)]' : ''
                  }`}
                >
                  {stats.pendingCount}
                </div>
              </div>

              <div className="px-4 py-3.5 border-r sm:border-r-0 xl:border-r border-b xl:border-b-0 border-[var(--tw-border)]">
                <div className="flex items-center gap-1.5 text-[11px] text-[var(--tw-text-muted)]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[var(--tw-crimson)]" aria-hidden="true" />
                  Blocked Threats
                </div>
                <div className="text-2xl font-bold font-mono tabular-nums mt-1 tracking-tight text-[var(--tw-crimson-text)]">
                  {stats.blockedCalls + stats.quarantinedTools}
                </div>
              </div>

              <div className="px-4 py-3.5 border-b sm:border-b-0 sm:border-r border-[var(--tw-border)]">
                <div className="flex items-center gap-1.5 text-[11px] text-[var(--tw-text-muted)]">
                  <span className="w-1.5 h-1.5 rounded-full bg-[var(--tw-amber)]" aria-hidden="true" />
                  Secrets Redacted
                </div>
                <div className="text-2xl font-bold font-mono tabular-nums mt-1 tracking-tight text-[var(--tw-amber-text)]">
                  {stats.secretsRedactedTotal}
                </div>
              </div>

              <div className="px-4 py-3.5 col-span-2 sm:col-span-2 xl:col-span-1 flex flex-col justify-center">
                <div className="flex items-center gap-1.5 text-[11px] text-[var(--tw-text-muted)]">
                  <span
                    className={`w-1.5 h-1.5 rounded-full ${
                      stats.chainValid ? 'bg-[var(--tw-emerald)]' : 'bg-[var(--tw-crimson)]'
                    }`}
                    aria-hidden="true"
                  />
                  Audit Chain
                </div>
                <div
                  className={`text-sm font-bold mt-1.5 inline-flex items-center gap-1.5 ${
                    stats.chainValid ? 'text-[var(--tw-emerald-text)]' : 'text-[var(--tw-crimson-text)]'
                  }`}
                >
                  {stats.chainValid ? (
                    <>
                      <ShieldCheck className="w-4 h-4" /> SHA-256 Verified
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="w-4 h-4" /> Tamper Alert
                    </>
                  )}
                </div>
              </div>
            </section>

            {/* Active Paused Breakpoints */}
            {pending.length > 0 && (
              <div className="space-y-3">
                {pending.map((bp) => (
                  <BreakpointCard key={bp.id} bp={bp} onResolve={resolveBreakpoint} />
                ))}
              </div>
            )}

            {/* Traffic Stream + Docked Rail Inspector on >= 2xl (overlay drawer on < 2xl) */}
            <div className={`flex gap-4 items-start ${selectedEvent ? '2xl:grid 2xl:grid-cols-[minmax(0,1fr)_420px]' : ''}`}>
              <div className="flex-1 min-w-0 w-full space-y-3">
                {/* Search & Filter Bar */}
                <div className="flex flex-wrap items-center gap-2">
                  <div className="relative flex-1 min-w-[200px]">
                    <Search className="w-3.5 h-3.5 absolute left-3 top-1/2 -translate-y-1/2 text-[var(--tw-text-dim)] pointer-events-none" />
                    <input
                      ref={searchRef}
                      type="search"
                      aria-label="Search intercepted calls"
                      value={search}
                      onChange={(e) => setSearch(e.target.value)}
                      placeholder="Filter by server, tool, rule ID, or payload… (/)"
                      className="tw-input w-full text-xs pl-9 pr-3 py-2 rounded-xl"
                    />
                  </div>
                  <select
                    aria-label="Filter by severity"
                    value={sevFilter}
                    onChange={(e) => setSevFilter(e.target.value as Severity | '')}
                    className="tw-input text-xs rounded-xl px-3 py-2"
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
                    className="tw-input text-xs rounded-xl px-3 py-2"
                  >
                    <option value="">All decisions</option>
                    <option value="allow">Allowed</option>
                    <option value="block">Blocked</option>
                    <option value="redact">Redacted</option>
                    <option value="edited">Edited</option>
                    <option value="mock">Mocked</option>
                  </select>
                </div>

                {/* Mobile Stacked Cards (< md) */}
                <div className="md:hidden space-y-2">
                  {filteredEvents.length === 0 ? (
                    <div className="glass-panel rounded-2xl p-8 text-center text-xs text-[var(--tw-text-dim)] space-y-2">
                      <p>
                        No MCP traffic yet. Open the menu and trigger a scenario in the{' '}
                        <strong className="text-[var(--tw-text)]">Live Attack Simulator</strong>.
                      </p>
                    </div>
                  ) : (
                    filteredEvents.map((ev) => {
                      const isSelected = selectedEvent?.id === ev.id;
                      return (
                        <button
                          key={ev.id}
                          type="button"
                          onClick={() => setSelectedEvent(ev)}
                          className="glass-panel w-full text-left rounded-2xl p-3.5 space-y-2 transition-colors hover:bg-[var(--tw-surface-hover)]"
                          style={isSelected ? { borderColor: 'var(--tw-cyan-border)' } : undefined}
                        >
                          <div className="flex items-start justify-between gap-2">
                            <div className="min-w-0">
                              <div className="font-mono font-semibold text-xs text-[var(--tw-text)] truncate">
                                {ev.toolName}
                              </div>
                              <div className="flex items-center gap-2 mt-0.5 text-[11px] font-mono text-[var(--tw-text-dim)] tabular-nums">
                                <span className="text-[var(--tw-cyan-text)] truncate">{ev.serverName}</span>
                                <span>·</span>
                                <span>{formatTime(ev.timestamp)}</span>
                              </div>
                            </div>
                            <DecisionBadge decision={ev.decision} />
                          </div>
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                              {ev.secretsRedacted > 0 && (
                                <span className="inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.5 rounded border tw-badge-amber tabular-nums">
                                  <KeyRound className="w-2.5 h-2.5" /> {ev.secretsRedacted} redacted
                                </span>
                              )}
                              {ev.findings.length > 0 && <SeverityPill severity={ev.severity} />}
                              {ev.findings.length === 0 && ev.secretsRedacted === 0 && (
                                <span className="text-[11px] text-[var(--tw-emerald-text)]">clean</span>
                              )}
                            </div>
                            <span className="font-mono text-[11px] text-[var(--tw-text-dim)] tabular-nums">
                              {ev.latencyMs}ms
                            </span>
                          </div>
                        </button>
                      );
                    })
                  )}
                </div>

                {/* Desktop / Tablet Traffic Table (md+) */}
                <div className="glass-panel rounded-2xl overflow-hidden hidden md:block">
                  <div className="tw-table-wrap" tabIndex={0} role="region" aria-label="Intercepted MCP traffic">
                    <table className="tw-table w-full text-xs text-left border-collapse">
                      <thead className="bg-[var(--tw-surface-2)] text-[var(--tw-text-muted)] border-b border-[var(--tw-border)]">
                        <tr>
                          <th className="py-2.5 px-3.5 font-semibold whitespace-nowrap">Time</th>
                          <th className="py-2.5 px-3.5 font-semibold whitespace-nowrap">Server</th>
                          <th className="py-2.5 px-3.5 font-semibold whitespace-nowrap">Tool</th>
                          <th className="py-2.5 px-3.5 font-semibold whitespace-nowrap">Decision</th>
                          <th className="py-2.5 px-3.5 font-semibold">Findings / DLP</th>
                          <th className="py-2.5 px-3.5 font-semibold text-right whitespace-nowrap">Latency</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[var(--tw-border)]">
                        {filteredEvents.length === 0 ? (
                          <tr>
                            <td colSpan={6} className="py-12 px-4 text-center text-[var(--tw-text-dim)]">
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
                                onKeyDown={(e) => {
                                  if (e.key === 'Enter' || e.key === ' ') {
                                    e.preventDefault();
                                    setSelectedEvent(ev);
                                  }
                                }}
                                tabIndex={0}
                                className="cursor-pointer transition-colors hover:bg-[var(--tw-surface-hover)] focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-[var(--tw-cyan)]"
                                style={
                                  isSelected
                                    ? { background: 'color-mix(in srgb, var(--tw-cyan) 10%, transparent)' }
                                    : undefined
                                }
                              >
                                <td className="py-2.5 px-3.5 font-mono tabular-nums text-[var(--tw-text-dim)] whitespace-nowrap">
                                  {formatTime(ev.timestamp)}
                                </td>
                                <td className="py-2.5 px-3.5 font-mono text-[var(--tw-cyan-text)] whitespace-nowrap">
                                  {ev.serverName}
                                </td>
                                <td className="py-2.5 px-3.5 font-mono font-semibold whitespace-nowrap">
                                  {ev.toolName}
                                </td>
                                <td className="py-2.5 px-3.5 whitespace-nowrap">
                                  <DecisionBadge decision={ev.decision} />
                                </td>
                                <td className="py-2.5 px-3.5 min-w-0">
                                  <div className="flex flex-wrap items-center gap-1.5">
                                    {ev.secretsRedacted > 0 && (
                                      <span className="inline-flex items-center gap-1 text-[10px] font-bold px-1.5 py-0.5 rounded border tw-badge-amber tabular-nums">
                                        <KeyRound className="w-2.5 h-2.5" /> {ev.secretsRedacted} redacted
                                      </span>
                                    )}
                                    {ev.findings.length > 0 && (
                                      <>
                                        <SeverityPill severity={ev.severity} />
                                        <span className="text-[11px] text-[var(--tw-text-muted)] truncate max-w-[220px]">
                                          {ev.findings[0].title}
                                        </span>
                                      </>
                                    )}
                                    {ev.findings.length === 0 && ev.secretsRedacted === 0 && (
                                      <span className="text-[11px] text-[var(--tw-emerald-text)]">clean</span>
                                    )}
                                  </div>
                                </td>
                                <td className="py-2.5 px-3.5 text-right font-mono tabular-nums text-[var(--tw-text-dim)] whitespace-nowrap">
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
                <EventInspector
                  event={selectedEvent}
                  onClose={() => setSelectedEvent(null)}
                  onError={(msg) => showError('inspector', msg)}
                />
              )}
            </div>
          </>
        )}

        {tab === 'scanner' && <ScannerPlaygroundView />}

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
