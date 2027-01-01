export type Severity = 'low' | 'medium' | 'high' | 'critical';
export type Decision = 'allow' | 'block' | 'redact' | 'mock' | 'edited' | 'pending';
export type FirewallMode = 'monitor' | 'balanced' | 'strict';
export type RuleAction = 'allow' | 'ask' | 'block';
export type ScanTestTarget = 'request' | 'response' | 'tool_definition';

export interface ThreatFinding {
  ruleId: string;
  category: string;
  severity: Severity;
  title: string;
  description: string;
  evidence?: string;
  field?: string;
}

export interface ToolRule {
  id: string;
  server: string;
  tool: string;
  action: RuleAction;
  note?: string;
}

export interface PolicyConfig {
  mode: FirewallMode;
  dlpRedaction: boolean;
  blockOnCritical: boolean;
  blockPromptInjection: boolean;
  autoQuarantineRugPulls: boolean;
  breakpointTimeoutMs: number;
  protectedPaths: string[];
  rules: ToolRule[];
  httpUpstreams: Record<string, string>;
  webhookUrl?: string;
  sanitizePromptInjection?: boolean;
}

export interface ScanTestRequest {
  serverName?: string;
  toolName?: string;
  target: ScanTestTarget;
  payload: unknown;
}

export interface ScanTestResponse {
  findings: ThreatFinding[];
  severity: Severity;
  redactedPreview: unknown;
  secretsRedacted: number;
  secretTypes: string[];
  durationMs: number;
}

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
  status: 'trusted' | 'poisoned' | 'quarantined';
  firstSeenAt: string;
  lastSeenAt: string;
  findings: ThreatFinding[];
  rugPull?: RugPullDiff;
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
