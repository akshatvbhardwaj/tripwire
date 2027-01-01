export type Severity = 'low' | 'medium' | 'high' | 'critical';

export type Decision = 'allow' | 'block' | 'redact' | 'mock' | 'edited' | 'pending';

export type FirewallMode = 'monitor' | 'balanced' | 'strict';

export type RuleAction = 'allow' | 'ask' | 'block';

export type FindingCategory =
  | 'secret-dlp'
  | 'prompt-injection'
  | 'destructive-command'
  | 'protected-path'
  | 'tool-poisoning'
  | 'rug-pull'
  | 'suspicious-egress';

export interface ThreatFinding {
  ruleId: string;
  category: FindingCategory;
  severity: Severity;
  title: string;
  description: string;
  evidence?: string;
  field?: string;
}

export interface ToolRule {
  id: string;
  server: string; // exact name or '*'
  tool: string; // exact name, prefix*, or '*'
  action: RuleAction;
  note?: string;
}

export interface PolicyConfig {
  mode: FirewallMode;
  dlpRedaction: boolean;
  blockOnCritical: boolean;
  blockPromptInjection: boolean;
  autoQuarantineRugPulls: boolean;
  sanitizePromptInjection?: boolean;
  webhookUrl?: string;
  breakpointTimeoutMs: number;
  protectedPaths: string[];
  rules: ToolRule[];
  httpUpstreams: Record<string, string>;
}

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema?: Record<string, unknown>;
  annotations?: Record<string, unknown>;
}

export type ToolLockStatus = 'trusted' | 'poisoned' | 'quarantined';

export interface RugPullDiff {
  previousHash: string;
  newHash: string;
  previousDescription: string;
  newDescription: string;
  previousSchema: Record<string, unknown>;
  newSchema: Record<string, unknown>;
  detectedAt: string;
}

export interface ToolLockEntry {
  serverName: string;
  toolName: string;
  hash: string;
  description: string;
  inputSchema: Record<string, unknown>;
  status: ToolLockStatus;
  firstSeenAt: string;
  lastSeenAt: string;
  findings: ThreatFinding[];
  rugPull?: RugPullDiff;
}

export interface RugPullAlert {
  id: string;
  serverName: string;
  toolName: string;
  reason: 'hash-mismatch' | 'tool-poisoning';
  severity: Severity;
  previousHash?: string;
  newHash: string;
  previousDescription?: string;
  newDescription: string;
  previousSchema?: Record<string, unknown>;
  newSchema: Record<string, unknown>;
  findings: ThreatFinding[];
  detectedAt: string;
  status: ToolLockStatus;
}

export interface McpEvent {
  id: string;
  seq?: number;
  timestamp: string;
  serverName: string;
  method: string;
  toolName: string;
  direction: 'request' | 'response' | 'system';
  decision: Decision;
  severity: Severity;
  latencyMs: number;
  findings: ThreatFinding[];
  requestPreview: unknown;
  responsePreview: unknown;
  secretsRedacted: number;
  secretTypes: string[];
  ruleMatched?: string;
  prevHash?: string;
  eventHash?: string;
}

export type ResolutionAction =
  | 'allow_once'
  | 'allow_always'
  | 'edit_args'
  | 'mock_response'
  | 'block';

export interface BreakpointResolution {
  action: ResolutionAction;
  editedArgs?: Record<string, unknown>;
  mockResponse?: unknown;
  reason?: string;
}

export interface PendingBreakpoint {
  id: string;
  createdAt: string;
  expiresAt: string;
  serverName: string;
  method: string;
  toolName: string;
  args: Record<string, unknown>;
  findings: ThreatFinding[];
  severity: Severity;
  reason: string;
  ruleMatched?: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  totalEntries: number;
  brokenAtSeq?: number;
  expectedHash?: string;
  actualHash?: string;
  latestHash: string;
  checkedAt: string;
}

export interface DashboardStats {
  totalCalls: number;
  allowedCalls: number;
  blockedCalls: number;
  redactedCalls: number;
  mockedCalls: number;
  editedCalls: number;
  pendingCount: number;
  secretsRedactedTotal: number;
  rugPullCount: number;
  quarantinedTools: number;
  lockedTools: number;
  chainValid: boolean;
  mode: FirewallMode;
}

export interface DiscoveredClient {
  id: string;
  name: string;
  configPath: string;
  exists: boolean;
  hasBackup: boolean;
  servers: Array<{
    name: string;
    transport: 'stdio' | 'http';
    command?: string;
    url?: string;
    wrapped: boolean;
  }>;
}

export type WsServerMessage =
  | { type: 'snapshot'; data: { stats: DashboardStats; policy: PolicyConfig; pending: PendingBreakpoint[]; locks: ToolLockEntry[] } }
  | { type: 'event:new'; data: McpEvent }
  | { type: 'breakpoint:created'; data: PendingBreakpoint }
  | { type: 'breakpoint:resolved'; data: { id: string; action: ResolutionAction } }
  | { type: 'rugpull:detected'; data: RugPullAlert }
  | { type: 'locks:updated'; data: ToolLockEntry[] }
  | { type: 'policy:updated'; data: PolicyConfig }
  | { type: 'stats:updated'; data: DashboardStats }
  | { type: 'demo:status'; data: { scenario: string; status: 'running' | 'completed' | 'error'; message: string } };
