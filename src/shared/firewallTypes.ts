export type FirewallMode = 'enforce' | 'monitor' | 'strict';

export type Verdict = 'ALLOWED' | 'BLOCKED' | 'SHADOW_BLOCKED' | 'BYPASSED';

export type InspectionEngine =
  | 'fast-path'
  | 'hybrid-ai'
  | 'fail-open-bypass'
  | 'allowlist'
  | 'rate-limiter';

export type ThreatCategory =
  | 'NONE'
  | 'SQL_INJECTION'
  | 'XSS'
  | 'PATH_TRAVERSAL'
  | 'COMMAND_INJECTION'
  | 'SSRF'
  | 'PROTOTYPE_POLLUTION'
  | 'RATE_LIMIT'
  | 'BLOCKLIST_IP'
  | 'AI_ANOMALY'
  | 'PROMPT_INJECTION';

export interface FirewallRule {
  id: string;
  name: string;
  category: ThreatCategory;
  pattern: string;
  target: 'all' | 'path' | 'query' | 'body' | 'headers';
  action: 'block' | 'allow' | 'monitor';
  enabled: boolean;
  source: 'builtin' | 'ai' | 'custom';
  description: string;
  hits: number;
  createdAt: string;
}

export interface TrafficEvent {
  id: string;
  timestamp: string;
  sourceIp: string;
  method: string;
  path: string;
  querySummary: string;
  bodySnippet: string;
  userAgent: string;
  verdict: Verdict;
  inspectionEngine: InspectionEngine;
  threatCategory: ThreatCategory;
  riskScore: number;
  latencyMs: number;
  aiLatencyMs?: number;
  reason: string;
  matchedRuleId?: string;
  matchedRuleName?: string;
  modeAtTime: FirewallMode;
  canUndo: boolean;
}

export interface SystemSafetyConfig {
  mode: FirewallMode;
  emergencyBypass: boolean;
  failOpenOnAiError: boolean;
  aiInspectionEnabled: boolean;
  aiTimeoutMs: number;
  blockRiskThreshold: number;
  rateLimitPerMinute: number;
  protectedHealthPaths: string[];
  ipAllowlist: string[];
  ipBlocklist: string[];
}

export interface CircuitBreakerState {
  status: 'closed' | 'open';
  consecutiveFailures: number;
  lastError?: string;
  lastTrippedAt?: string;
  cooldownRemainingMs: number;
}

export interface FirewallStats {
  totalInspected: number;
  allowedCount: number;
  blockedCount: number;
  shadowBlockedCount: number;
  bypassedCount: number;
  aiInspectedCount: number;
  failOpenCount: number;
  avgLatencyMs: number;
}

export interface FirewallSnapshot {
  config: SystemSafetyConfig;
  circuitBreaker: CircuitBreakerState;
  stats: FirewallStats;
  rules: FirewallRule[];
  recentEvents: TrafficEvent[];
  aiConfigured: boolean;
}

export interface AiInspectionResult {
  verdict: 'ALLOW' | 'BLOCK' | 'CHALLENGE';
  riskScore: number;
  threatCategory: ThreatCategory;
  confidence: number;
  reason: string;
  recommendedMitigation: string;
}

export interface ProposedAiRule {
  name: string;
  category: ThreatCategory;
  pattern: string;
  target: 'all' | 'path' | 'query' | 'body' | 'headers';
  action: 'block' | 'allow' | 'monitor';
  description: string;
  explanation: string;
}
