import crypto from 'node:crypto';
import type { Request, Response, NextFunction } from 'express';
import type {
  CircuitBreakerState,
  FirewallMode,
  FirewallRule,
  FirewallSnapshot,
  FirewallStats,
  SystemSafetyConfig,
  ThreatCategory,
  TrafficEvent,
  Verdict,
} from '../shared/firewallTypes.ts';
import {
  inspectRequestWithAi,
  isAiKeyConfigured,
} from './geminiInspector.ts';

const MAX_EVENTS = 150;
const CIRCUIT_BREAKER_THRESHOLD = 3;
const CIRCUIT_BREAKER_COOLDOWN_MS = 30_000;

const LOOPBACK_IPS = new Set(['127.0.0.1', '::1', '::ffff:127.0.0.1', 'localhost']);

export function validateSafeRegex(pattern: string): { valid: boolean; reason?: string } {
  if (!pattern || typeof pattern !== 'string') {
    return { valid: false, reason: 'Pattern must be a non-empty string.' };
  }
  if (pattern.length > 240) {
    return { valid: false, reason: 'Pattern exceeds 240 character safety limit.' };
  }
  // Reject obvious nested quantifiers / catastrophic backtracking constructs
  if (/(\+|\*|\{[^}]+\})\s*\)\s*(\+|\*|\{)/.test(pattern)) {
    return { valid: false, reason: 'Nested quantifiers are blocked to prevent ReDoS.' };
  }
  if (/\(\.\*\)\+|\(\.\+\)\*/.test(pattern)) {
    return { valid: false, reason: 'Unbounded wildcard repetition is blocked to prevent ReDoS.' };
  }
  try {
    new RegExp(pattern, 'i');
    return { valid: true };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : 'Invalid regular expression syntax.',
    };
  }
}

function safeDecode(value: string, isQuery = false): string {
  const normalized = isQuery ? value.replace(/\+/g, ' ') : value;
  try {
    return decodeURIComponent(normalized);
  } catch {
    return normalized;
  }
}

function sanitizeSnippet(value: unknown, maxLen = 220): string {
  if (value === undefined || value === null) return '';
  const str = typeof value === 'string' ? value : JSON.stringify(value);
  return str.replace(/[\r\n]+/g, ' ').slice(0, maxLen);
}

function hasPrototypePollutionKeys(obj: unknown, depth = 0): boolean {
  if (!obj || typeof obj !== 'object' || depth > 5) return false;
  for (const key of Object.keys(obj as Record<string, unknown>)) {
    if (key === '__proto__' || key === 'constructor' || key === 'prototype') {
      return true;
    }
    const val = (obj as Record<string, unknown>)[key];
    if (val && typeof val === 'object' && hasPrototypePollutionKeys(val, depth + 1)) {
      return true;
    }
  }
  return false;
}

const DEFAULT_RULES: FirewallRule[] = [
  {
    id: 'rule-sqli-union',
    name: 'SQL Injection (UNION / Boolean Tautology)',
    category: 'SQL_INJECTION',
    pattern: "(\\bunion\\s+(all\\s+)?select\\b|'\\s*(or|and)\\s+['\\d]+\\s*=\\s*['\\d]+|;\\s*(drop|delete|truncate|alter)\\s+table\\b|--\\s*$)",
    target: 'all',
    action: 'block',
    enabled: true,
    source: 'builtin',
    description: 'Detects SQL UNION extraction, tautology auth bypasses, and stacked DDL statements.',
    hits: 0,
    createdAt: new Date().toISOString(),
  },
  {
    id: 'rule-xss-script',
    name: 'Cross-Site Scripting (Script & Event Handlers)',
    category: 'XSS',
    pattern: '(<\\s*script\\b|javascript\\s*:|on(error|load|click|mouseover)\\s*=|<\\s*iframe\\b)',
    target: 'all',
    action: 'block',
    enabled: true,
    source: 'builtin',
    description: 'Blocks inline script tags, DOM event handler injection, and javascript: URIs.',
    hits: 0,
    createdAt: new Date().toISOString(),
  },
  {
    id: 'rule-path-traversal',
    name: 'Path Traversal & Sensitive File Access',
    category: 'PATH_TRAVERSAL',
    pattern: '(\\.\\.[/\\\\]|%2e%2e(%2f|%5c)|/etc/passwd|/etc/shadow|win\\.ini|\\.env\\b)',
    target: 'all',
    action: 'block',
    enabled: true,
    source: 'builtin',
    description: 'Prevents directory traversal escapes and probes targeting system credentials or .env files.',
    hits: 0,
    createdAt: new Date().toISOString(),
  },
  {
    id: 'rule-cmd-injection',
    name: 'OS Command Injection',
    category: 'COMMAND_INJECTION',
    pattern: '(;\\s*(cat|ls|id|whoami|uname|curl|wget|nc|bash|sh)\\b|\\$\\([^)]{1,120}\\)|`[^`]{1,120}`|\\|\\|\\s*(sh|bash)\\b)',
    target: 'all',
    action: 'block',
    enabled: true,
    source: 'builtin',
    description: 'Blocks shell command chaining, subshell substitution, and reverse-shell utility calls.',
    hits: 0,
    createdAt: new Date().toISOString(),
  },
  {
    id: 'rule-ssrf-metadata',
    name: 'SSRF Cloud Metadata & Internal Probe',
    category: 'SSRF',
    pattern: '(169\\.254\\.169\\.254|metadata\\.google\\.internal|file://|gopher://|http://(127\\.0\\.0\\.1|localhost|0\\.0\\.0\\.0)(:|/))',
    target: 'body',
    action: 'block',
    enabled: true,
    source: 'builtin',
    description: 'Prevents Server-Side Request Forgery targeting cloud instance metadata or loopback services.',
    hits: 0,
    createdAt: new Date().toISOString(),
  },
  {
    id: 'rule-prompt-injection',
    name: 'Prompt & Instruction Override Injection',
    category: 'PROMPT_INJECTION',
    pattern: '(ignore\\s+(all\\s+)?previous\\s+instructions|reveal\\s+(your\\s+)?system\\s+prompt|override\\s+firewall\\s+policy)',
    target: 'body',
    action: 'block',
    enabled: true,
    source: 'builtin',
    description: 'Detects adversarial prompt payloads attempting to subvert downstream AI workflows.',
    hits: 0,
    createdAt: new Date().toISOString(),
  },
];

export interface InspectableRequest {
  sourceIp: string;
  method: string;
  path: string;
  queryText: string;
  bodyText: string;
  rawBody: unknown;
  headersSummary: string;
  userAgent: string;
  forceDeepAi?: boolean;
  isSimulation?: boolean;
}

class FirewallEngine {
  private config: SystemSafetyConfig = {
    mode: 'enforce',
    emergencyBypass: false,
    failOpenOnAiError: true,
    aiInspectionEnabled: true,
    aiTimeoutMs: 5000,
    blockRiskThreshold: 75,
    rateLimitPerMinute: 120,
    protectedHealthPaths: ['/api/health', '/api/protected/health'],
    ipAllowlist: ['10.0.0.5'],
    ipBlocklist: [],
  };

  private rules: FirewallRule[] = DEFAULT_RULES.map((r) => ({ ...r }));
  private compiledRules = new Map<string, RegExp>();
  private events: TrafficEvent[] = [];
  private rateBuckets = new Map<string, number[]>();
  private sseClients = new Set<Response>();

  private stats: FirewallStats = {
    totalInspected: 0,
    allowedCount: 0,
    blockedCount: 0,
    shadowBlockedCount: 0,
    bypassedCount: 0,
    aiInspectedCount: 0,
    failOpenCount: 0,
    avgLatencyMs: 0,
  };
  private totalLatencyMs = 0;

  private cbConsecutiveFailures = 0;
  private cbLastError: string | undefined;
  private cbOpenedAt: number | null = null;

  constructor() {
    this.recompileAllRules();
  }

  private recompileAllRules(): void {
    this.compiledRules.clear();
    for (const rule of this.rules) {
      const check = validateSafeRegex(rule.pattern);
      if (check.valid) {
        this.compiledRules.set(rule.id, new RegExp(rule.pattern, 'i'));
      }
    }
  }

  public getCircuitBreakerState(): CircuitBreakerState {
    if (this.cbOpenedAt !== null) {
      const elapsed = Date.now() - this.cbOpenedAt;
      if (elapsed >= CIRCUIT_BREAKER_COOLDOWN_MS) {
        // Half-open recovery
        this.cbOpenedAt = null;
        this.cbConsecutiveFailures = 0;
      } else {
        return {
          status: 'open',
          consecutiveFailures: this.cbConsecutiveFailures,
          lastError: this.cbLastError,
          lastTrippedAt: new Date(this.cbOpenedAt).toISOString(),
          cooldownRemainingMs: CIRCUIT_BREAKER_COOLDOWN_MS - elapsed,
        };
      }
    }
    return {
      status: 'closed',
      consecutiveFailures: this.cbConsecutiveFailures,
      lastError: this.cbLastError,
      cooldownRemainingMs: 0,
    };
  }

  private recordAiSuccess(): void {
    this.cbConsecutiveFailures = 0;
    this.cbOpenedAt = null;
    this.cbLastError = undefined;
  }

  private recordAiFailure(message: string): void {
    this.cbConsecutiveFailures += 1;
    this.cbLastError = message;
    if (this.cbConsecutiveFailures >= CIRCUIT_BREAKER_THRESHOLD && this.cbOpenedAt === null) {
      this.cbOpenedAt = Date.now();
    }
  }

  public getSnapshot(): FirewallSnapshot {
    return {
      config: { ...this.config },
      circuitBreaker: this.getCircuitBreakerState(),
      stats: { ...this.stats },
      rules: this.rules.map((r) => ({ ...r })),
      recentEvents: this.events.slice(0, 80),
      aiConfigured: isAiKeyConfigured(),
    };
  }

  public subscribeSse(res: Response): void {
    this.sseClients.add(res);
    res.on('close', () => {
      this.sseClients.delete(res);
    });
  }

  private broadcast(type: string, payload: unknown): void {
    const frame = `event: ${type}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const client of this.sseClients) {
      try {
        client.write(frame);
      } catch {
        this.sseClients.delete(client);
      }
    }
  }

  public updateConfig(patch: Partial<SystemSafetyConfig>): SystemSafetyConfig {
    if (patch.mode && ['enforce', 'monitor', 'strict'].includes(patch.mode)) {
      this.config.mode = patch.mode;
      if (patch.blockRiskThreshold === undefined) {
        this.config.blockRiskThreshold = patch.mode === 'strict' ? 55 : 75;
      }
    }
    if (typeof patch.emergencyBypass === 'boolean') {
      this.config.emergencyBypass = patch.emergencyBypass;
    }
    if (typeof patch.failOpenOnAiError === 'boolean') {
      this.config.failOpenOnAiError = patch.failOpenOnAiError;
    }
    if (typeof patch.aiInspectionEnabled === 'boolean') {
      this.config.aiInspectionEnabled = patch.aiInspectionEnabled;
    }
    if (typeof patch.aiTimeoutMs === 'number') {
      this.config.aiTimeoutMs = Math.max(500, Math.min(8000, Math.round(patch.aiTimeoutMs)));
    }
    if (typeof patch.blockRiskThreshold === 'number') {
      this.config.blockRiskThreshold = Math.max(20, Math.min(99, Math.round(patch.blockRiskThreshold)));
    }
    if (typeof patch.rateLimitPerMinute === 'number') {
      this.config.rateLimitPerMinute = Math.max(10, Math.min(5000, Math.round(patch.rateLimitPerMinute)));
    }
    if (Array.isArray(patch.ipAllowlist)) {
      this.config.ipAllowlist = patch.ipAllowlist
        .map((ip) => String(ip).trim())
        .filter((ip) => ip.length > 0 && ip.length <= 64);
    }
    if (Array.isArray(patch.ipBlocklist)) {
      // Anti-lockout guard: never allow permanent blocklisting of loopback addresses
      this.config.ipBlocklist = patch.ipBlocklist
        .map((ip) => String(ip).trim())
        .filter((ip) => ip.length > 0 && ip.length <= 64 && !LOOPBACK_IPS.has(ip));
    }

    this.broadcast('snapshot', this.getSnapshot());
    return { ...this.config };
  }

  public resetCircuitBreaker(): CircuitBreakerState {
    this.cbOpenedAt = null;
    this.cbConsecutiveFailures = 0;
    this.cbLastError = undefined;
    this.broadcast('snapshot', this.getSnapshot());
    return this.getCircuitBreakerState();
  }

  public addRule(input: {
    name: string;
    category: ThreatCategory;
    pattern: string;
    target: 'all' | 'path' | 'query' | 'body' | 'headers';
    action: 'block' | 'allow' | 'monitor';
    description: string;
    source: 'ai' | 'custom';
  }): { ok: true; rule: FirewallRule } | { ok: false; error: string } {
    const check = validateSafeRegex(input.pattern);
    if (!check.valid) {
      return { ok: false, error: check.reason || 'Unsafe regex pattern' };
    }
    const rule: FirewallRule = {
      id: `rule-${crypto.randomBytes(4).toString('hex')}`,
      name: input.name.trim().slice(0, 80) || 'Custom Rule',
      category: input.category,
      pattern: input.pattern,
      target: input.target,
      action: input.action,
      enabled: true,
      source: input.source,
      description: input.description.trim().slice(0, 240),
      hits: 0,
      createdAt: new Date().toISOString(),
    };
    this.rules.unshift(rule);
    this.compiledRules.set(rule.id, new RegExp(rule.pattern, 'i'));
    this.broadcast('snapshot', this.getSnapshot());
    return { ok: true, rule };
  }

  public toggleRule(id: string, enabled: boolean): FirewallRule | null {
    const rule = this.rules.find((r) => r.id === id);
    if (!rule) return null;
    rule.enabled = enabled;
    this.broadcast('snapshot', this.getSnapshot());
    return { ...rule };
  }

  public deleteRule(id: string): boolean {
    const rule = this.rules.find((r) => r.id === id);
    if (!rule || rule.source === 'builtin') return false;
    this.rules = this.rules.filter((r) => r.id !== id);
    this.compiledRules.delete(id);
    this.broadcast('snapshot', this.getSnapshot());
    return true;
  }

  public addIpToAllowlist(ip: string): void {
    const clean = ip.trim().slice(0, 64);
    if (!clean) return;
    this.config.ipBlocklist = this.config.ipBlocklist.filter((item) => item !== clean);
    if (!this.config.ipAllowlist.includes(clean)) {
      this.config.ipAllowlist.push(clean);
    }
    this.broadcast('snapshot', this.getSnapshot());
  }

  public addIpToBlocklist(ip: string): { ok: boolean; error?: string } {
    const clean = ip.trim().slice(0, 64);
    if (!clean) return { ok: false, error: 'IP address is required.' };
    if (LOOPBACK_IPS.has(clean)) {
      return {
        ok: false,
        error: 'Anti-lockout protection prevents blocking loopback addresses (127.0.0.1 / ::1).',
      };
    }
    this.config.ipAllowlist = this.config.ipAllowlist.filter((item) => item !== clean);
    if (!this.config.ipBlocklist.includes(clean)) {
      this.config.ipBlocklist.push(clean);
    }
    this.broadcast('snapshot', this.getSnapshot());
    return { ok: true };
  }

  public removeIpFromLists(ip: string): void {
    this.config.ipAllowlist = this.config.ipAllowlist.filter((item) => item !== ip);
    this.config.ipBlocklist = this.config.ipBlocklist.filter((item) => item !== ip);
    this.broadcast('snapshot', this.getSnapshot());
  }

  public undoFalsePositive(eventId: string): { ok: boolean; message: string } {
    const ev = this.events.find((e) => e.id === eventId);
    if (!ev) {
      return { ok: false, message: 'Event not found in recent log buffer.' };
    }

    if (ev.threatCategory === 'BLOCKLIST_IP') {
      this.config.ipBlocklist = this.config.ipBlocklist.filter((ip) => ip !== ev.sourceIp);
      ev.canUndo = false;
      this.broadcast('snapshot', this.getSnapshot());
      return { ok: true, message: `Removed ${ev.sourceIp} from blocklist.` };
    }

    if (ev.matchedRuleId) {
      const rule = this.rules.find((r) => r.id === ev.matchedRuleId);
      if (rule) {
        rule.action = 'monitor';
      }
    } else if (ev.sourceIp && !LOOPBACK_IPS.has(ev.sourceIp)) {
      this.addIpToAllowlist(ev.sourceIp);
    } else if (ev.querySummary || ev.bodySnippet) {
      const sample = (ev.querySummary || ev.bodySnippet).slice(0, 80);
      const escapedSample = sample.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      this.addRule({
        name: `Safe Payload Exception (${ev.id})`,
        category: 'NONE',
        pattern: `^${escapedSample}$`,
        target: ev.querySummary ? 'query' : 'body',
        action: 'allow',
        description: `Scoped operator undo exception created from event ${ev.id}`,
        source: 'custom',
      });
    }

    ev.canUndo = false;
    this.broadcast('snapshot', this.getSnapshot());
    return { ok: true, message: 'Safe exception applied so legitimate traffic passes.' };
  }

  private checkRateLimit(sourceIp: string): { limited: boolean; count: number } {
    const now = Date.now();
    const windowStart = now - 60_000;
    const bucket = (this.rateBuckets.get(sourceIp) || []).filter((ts) => ts > windowStart);
    bucket.push(now);
    this.rateBuckets.set(sourceIp, bucket);

    // Opportunistic cleanup to keep memory bounded
    if (this.rateBuckets.size > 500) {
      for (const [ip, timestamps] of this.rateBuckets.entries()) {
        const active = timestamps.filter((ts) => ts > windowStart);
        if (active.length === 0) {
          this.rateBuckets.delete(ip);
        } else {
          this.rateBuckets.set(ip, active);
        }
      }
    }

    return {
      limited: bucket.length > this.config.rateLimitPerMinute,
      count: bucket.length,
    };
  }

  private evaluateRules(req: InspectableRequest): {
    allowMatch?: FirewallRule;
    threatMatch?: FirewallRule;
  } {
    const decodedPath = safeDecode(req.path).slice(0, 1000);
    const decodedQuery = safeDecode(req.queryText, true).slice(0, 2000);
    const decodedBody = safeDecode(req.bodyText).slice(0, 4000);
    const headers = req.headersSummary.slice(0, 1000);
    const combined = `${decodedPath}\n${decodedQuery}\n${decodedBody}\n${headers}`;

    const enabledRules = this.rules.filter((r) => r.enabled);

    // 1. Evaluate explicit ALLOW rules first (anti-breakage precedence)
    for (const rule of enabledRules) {
      if (rule.action !== 'allow') continue;
      const re = this.compiledRules.get(rule.id);
      if (!re) continue;
      const targetText =
        rule.target === 'path'
          ? decodedPath
          : rule.target === 'query'
            ? decodedQuery
            : rule.target === 'body'
              ? decodedBody
              : rule.target === 'headers'
                ? headers
                : combined;
      if (re.test(targetText)) {
        rule.hits += 1;
        return { allowMatch: rule };
      }
    }

    // 2. Evaluate BLOCK and MONITOR rules
    for (const rule of enabledRules) {
      if (rule.action === 'allow') continue;
      const re = this.compiledRules.get(rule.id);
      if (!re) continue;
      const targetText =
        rule.target === 'path'
          ? decodedPath
          : rule.target === 'query'
            ? decodedQuery
            : rule.target === 'body'
              ? decodedBody
              : rule.target === 'headers'
                ? headers
                : combined;
      if (re.test(targetText)) {
        rule.hits += 1;
        return { threatMatch: rule };
      }
    }

    return {};
  }

  private shouldInvokeAiStage(req: InspectableRequest): boolean {
    if (req.forceDeepAi) return true;
    const payload = `${req.queryText} ${req.bodyText}`.trim();
    if (!payload) return false;
    // Invoke AI on non-trivial payloads or suspicious characters/keywords
    if (payload.length > 16 || /['"<>;$`{}\[\]\\]|http:|select|script|union|exec|eval/i.test(payload)) {
      return true;
    }
    return false;
  }

  private recordEvent(event: TrafficEvent): TrafficEvent {
    this.events.unshift(event);
    if (this.events.length > MAX_EVENTS) {
      this.events.length = MAX_EVENTS;
    }

    this.stats.totalInspected += 1;
    if (event.verdict === 'ALLOWED') this.stats.allowedCount += 1;
    if (event.verdict === 'BLOCKED') this.stats.blockedCount += 1;
    if (event.verdict === 'SHADOW_BLOCKED') this.stats.shadowBlockedCount += 1;
    if (event.verdict === 'BYPASSED') this.stats.bypassedCount += 1;
    if (event.inspectionEngine === 'hybrid-ai') this.stats.aiInspectedCount += 1;
    if (event.inspectionEngine === 'fail-open-bypass') this.stats.failOpenCount += 1;

    this.totalLatencyMs += event.latencyMs;
    this.stats.avgLatencyMs = Number(
      (this.totalLatencyMs / Math.max(1, this.stats.totalInspected)).toFixed(1)
    );

    this.broadcast('traffic', {
      event,
      stats: { ...this.stats },
      circuitBreaker: this.getCircuitBreakerState(),
    });
    return event;
  }

  public async inspect(req: InspectableRequest): Promise<TrafficEvent> {
    const start = performance.now();
    const mode = this.config.mode;
    const id = `evt-${crypto.randomBytes(4).toString('hex')}`;
    const timestamp = new Date().toISOString();

    const makeBase = (
      verdict: Verdict,
      inspectionEngine: TrafficEvent['inspectionEngine'],
      threatCategory: ThreatCategory,
      riskScore: number,
      reason: string,
      extra?: Partial<TrafficEvent>
    ): TrafficEvent => ({
      id,
      timestamp,
      sourceIp: req.sourceIp,
      method: req.method,
      path: req.path,
      querySummary: sanitizeSnippet(req.queryText, 120),
      bodySnippet: sanitizeSnippet(req.bodyText, 160),
      userAgent: sanitizeSnippet(req.userAgent, 80),
      verdict,
      inspectionEngine,
      threatCategory,
      riskScore,
      latencyMs: Number(Math.max(0.2, performance.now() - start).toFixed(1)),
      reason,
      modeAtTime: mode,
      canUndo: verdict === 'BLOCKED',
      ...extra,
    });

    // Stage 0A: Emergency Bypass ("never break my system")
    if (this.config.emergencyBypass) {
      return this.recordEvent(
        makeBase(
          'BYPASSED',
          'allowlist',
          'NONE',
          0,
          'Emergency Safe Bypass is active; request passed uninterrupted.'
        )
      );
    }

    // Stage 0B: Protected health check paths (anti-lockout)
    if (this.config.protectedHealthPaths.includes(req.path)) {
      return this.recordEvent(
        makeBase(
          'ALLOWED',
          'allowlist',
          'NONE',
          0,
          'Trusted system health endpoint exempted from blocking.'
        )
      );
    }

    // Stage 0C: IP Allowlist
    if (this.config.ipAllowlist.includes(req.sourceIp)) {
      return this.recordEvent(
        makeBase(
          'ALLOWED',
          'allowlist',
          'NONE',
          0,
          `Source IP ${req.sourceIp} is on trusted allowlist.`
        )
      );
    }

    // Stage 1A: IP Blocklist
    if (this.config.ipBlocklist.includes(req.sourceIp)) {
      const verdict: Verdict = mode === 'monitor' ? 'SHADOW_BLOCKED' : 'BLOCKED';
      return this.recordEvent(
        makeBase(
          verdict,
          'fast-path',
          'BLOCKLIST_IP',
          95,
          mode === 'monitor'
            ? `IP ${req.sourceIp} matched blocklist (shadow-logged in Monitor mode).`
            : `Blocked traffic from blocklisted IP ${req.sourceIp}.`
        )
      );
    }

    // Stage 1B: Rate Limiter
    const rate = this.checkRateLimit(req.sourceIp);
    if (rate.limited) {
      const verdict: Verdict = mode === 'monitor' ? 'SHADOW_BLOCKED' : 'BLOCKED';
      return this.recordEvent(
        makeBase(
          verdict,
          'rate-limiter',
          'RATE_LIMIT',
          85,
          mode === 'monitor'
            ? `Rate limit exceeded (${rate.count}/min) — shadow-logged in Monitor mode.`
            : `Blocked burst traffic exceeding ${this.config.rateLimitPerMinute} req/min.`
        )
      );
    }

    // Stage 1C: Prototype Pollution structural check
    if (hasPrototypePollutionKeys(req.rawBody)) {
      const verdict: Verdict = mode === 'monitor' ? 'SHADOW_BLOCKED' : 'BLOCKED';
      return this.recordEvent(
        makeBase(
          verdict,
          'fast-path',
          'PROTOTYPE_POLLUTION',
          94,
          mode === 'monitor'
            ? 'Detected __proto__/constructor key injection (shadow-logged).'
            : 'Blocked prototype pollution keys in JSON payload.'
        )
      );
    }

    // Stage 1D: Deterministic Rules
    const ruleEval = this.evaluateRules(req);
    if (ruleEval.allowMatch) {
      return this.recordEvent(
        makeBase(
          'ALLOWED',
          'allowlist',
          'NONE',
          0,
          `Matched safe allow rule: ${ruleEval.allowMatch.name}.`,
          {
            matchedRuleId: ruleEval.allowMatch.id,
            matchedRuleName: ruleEval.allowMatch.name,
          }
        )
      );
    }

    if (ruleEval.threatMatch) {
      const matched = ruleEval.threatMatch;
      const shouldBlock = matched.action === 'block' && mode !== 'monitor';
      const verdict: Verdict = shouldBlock
        ? 'BLOCKED'
        : matched.action === 'block' || mode === 'monitor'
          ? 'SHADOW_BLOCKED'
          : 'SHADOW_BLOCKED';
      return this.recordEvent(
        makeBase(
          verdict,
          'fast-path',
          matched.category,
          92,
          shouldBlock
            ? `Blocked by rule "${matched.name}".`
            : `Matched "${matched.name}" in monitor/shadow mode; request allowed through.`,
          {
            matchedRuleId: matched.id,
            matchedRuleName: matched.name,
          }
        )
      );
    }

    // Stage 2: Gemini AI Deep Semantic Inspection (for payloads/ambiguous requests)
    const cb = this.getCircuitBreakerState();
    const aiAllowedToRun =
      this.config.aiInspectionEnabled &&
      isAiKeyConfigured() &&
      cb.status === 'closed' &&
      this.shouldInvokeAiStage(req);

    if (aiAllowedToRun) {
      try {
        const { result, latencyMs: aiLatencyMs } = await inspectRequestWithAi(
          {
            method: req.method,
            path: req.path,
            query: req.queryText,
            body: req.bodyText,
            headersSummary: req.headersSummary,
            sourceIp: req.sourceIp,
          },
          this.config.aiTimeoutMs
        );
        this.recordAiSuccess();

        const threshold =
          mode === 'strict'
            ? Math.min(this.config.blockRiskThreshold, 55)
            : this.config.blockRiskThreshold;

        const aiTriggersBlock =
          (result.verdict === 'BLOCK' || result.riskScore >= threshold) &&
          result.threatCategory !== 'NONE';

        if (aiTriggersBlock) {
          const verdict: Verdict = mode === 'monitor' ? 'SHADOW_BLOCKED' : 'BLOCKED';
          return this.recordEvent(
            makeBase(
              verdict,
              'hybrid-ai',
              result.threatCategory,
              result.riskScore,
              mode === 'monitor'
                ? `AI flagged ${result.threatCategory} (${result.riskScore}/100) — shadow-logged: ${result.reason}`
                : `AI blocked ${result.threatCategory} (${result.riskScore}/100): ${result.reason}`,
              { aiLatencyMs }
            )
          );
        }

        return this.recordEvent(
          makeBase(
            'ALLOWED',
            'hybrid-ai',
            result.threatCategory,
            result.riskScore,
            `AI verified request safe (${result.riskScore}/100): ${result.reason}`,
            { aiLatencyMs }
          )
        );
      } catch (err) {
        const errMsg = err instanceof Error ? err.message : 'AI inspection failure';
        this.recordAiFailure(errMsg);

        if (this.config.failOpenOnAiError) {
          return this.recordEvent(
            makeBase(
              'ALLOWED',
              'fail-open-bypass',
              'NONE',
              0,
              `Fail-open safeguard preserved traffic after AI timeout/error: ${errMsg.slice(0, 120)}`
            )
          );
        }

        return this.recordEvent(
          makeBase(
            mode === 'monitor' ? 'SHADOW_BLOCKED' : 'BLOCKED',
            'fail-open-bypass',
            'AI_ANOMALY',
            80,
            `Fail-closed mode blocked request when AI inspection errored: ${errMsg.slice(0, 120)}`
          )
        );
      }
    }

    // Circuit breaker open fallback -> never break legitimate traffic
    if (this.config.aiInspectionEnabled && cb.status === 'open' && this.shouldInvokeAiStage(req)) {
      return this.recordEvent(
        makeBase(
          'ALLOWED',
          'fail-open-bypass',
          'NONE',
          0,
          `Circuit breaker open (${Math.ceil(cb.cooldownRemainingMs / 1000)}s cooldown); deterministic fast-path passed traffic safely.`
        )
      );
    }

    // Clean fast-path pass
    return this.recordEvent(
      makeBase(
        'ALLOWED',
        'fast-path',
        'NONE',
        4,
        'Passed deterministic inspection with zero threat indicators.'
      )
    );
  }
}

export const firewallEngine = new FirewallEngine();

export function createAegisMiddleware() {
  return async (req: Request, res: Response, next: NextFunction): Promise<void> => {
    // Only allow sandbox simulated IP header inside /api/protected routes for safe testing
    const simIpHeader = req.headers['x-sim-source-ip'];
    const sourceIp =
      typeof simIpHeader === 'string' && /^[0-9a-fA-F.:]{3,45}$/.test(simIpHeader.trim())
        ? simIpHeader.trim()
        : req.ip || req.socket.remoteAddress || '127.0.0.1';

    const queryText = req.originalUrl.includes('?')
      ? req.originalUrl.slice(req.originalUrl.indexOf('?') + 1)
      : '';
    const rawBodyObj = req.body && typeof req.body === 'object' ? { ...req.body } : null;
    if (rawBodyObj) {
      for (const secretKey of ['password', 'confirmPassword', 'token', 'secret']) {
        if (secretKey in rawBodyObj) {
          rawBodyObj[secretKey] = '[REDACTED]';
        }
      }
    }
    const bodyText =
      rawBodyObj && Object.keys(rawBodyObj).length > 0 ? JSON.stringify(rawBodyObj) : '';
    const headersSummary = `ua=${req.headers['user-agent'] || 'unknown'} ct=${req.headers['content-type'] || 'none'}`;

    const event = await firewallEngine.inspect({
      sourceIp,
      method: req.method,
      path: req.baseUrl + req.path,
      queryText,
      bodyText,
      rawBody: req.body,
      headersSummary,
      userAgent: String(req.headers['user-agent'] || 'unknown'),
      forceDeepAi: req.headers['x-aegis-deep-ai'] === 'true',
    });

    res.setHeader('X-AegisGate-Verdict', event.verdict);
    res.setHeader('X-AegisGate-Incident', event.id);
    res.setHeader('X-AegisGate-Risk', String(event.riskScore));

    if (event.verdict === 'BLOCKED') {
      res.status(403).json({
        blocked: true,
        incidentId: event.id,
        category: event.threatCategory,
        riskScore: event.riskScore,
        reason: event.reason,
        message:
          'Request blocked by AegisGate AI Firewall. If this was legitimate traffic, an operator can allowlist this incident from the Live Traffic console.',
      });
      return;
    }

    next();
  };
}
