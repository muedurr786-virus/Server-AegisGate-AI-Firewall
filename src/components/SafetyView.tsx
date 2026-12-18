import { RefreshCw, ShieldCheck } from 'lucide-react';
import type {
  CircuitBreakerState,
  FirewallMode,
  SystemSafetyConfig,
} from '../shared/firewallTypes.ts';
import {
  resetCircuitBreaker,
  toggleMaintenanceBypass,
  updateFirewallConfig,
} from '../lib/firewallApi.ts';

interface SafetyViewProps {
  config: SystemSafetyConfig;
  circuitBreaker: CircuitBreakerState;
  isAdmin: boolean;
  onNotice: (msg: string, tone?: 'success' | 'error') => void;
}

const MODE_OPTIONS: Array<{
  mode: FirewallMode;
  title: string;
  description: string;
}> = [
  {
    mode: 'monitor',
    title: 'Monitor Only (Shadow)',
    description:
      'Evaluates rules and AI scoring without blocking any live requests. Ideal for tuning with zero risk of breaking production.',
  },
  {
    mode: 'enforce',
    title: 'Safe Enforce (Recommended)',
    description:
      'Blocks high-confidence threats while enforcing fail-open circuit breaking so AI latency or errors never drop legitimate traffic.',
  },
  {
    mode: 'strict',
    title: 'Strict Prevention',
    description:
      'Lowers the AI risk blocking threshold to 55/100 while preserving health check exemptions and anti-lockout allowlists.',
  },
];

export function SafetyView({ config, circuitBreaker, isAdmin, onNotice }: SafetyViewProps) {
  const applyPatch = async (patch: Partial<SystemSafetyConfig>, successMsg: string) => {
    try {
      await updateFirewallConfig(patch);
      onNotice(successMsg, 'success');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Failed to update safety configuration', 'error');
    }
  };

  const handleMaintenanceBypass = async () => {
    const next = !config.emergencyBypass;
    try {
      await toggleMaintenanceBypass(next);
      onNotice(
        next
          ? 'Emergency Safe Bypass activated.'
          : 'Emergency Safe Bypass deactivated; protection resumed.',
        'success'
      );
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Failed to toggle bypass', 'error');
    }
  };

  const handleResetBreaker = async () => {
    try {
      await resetCircuitBreaker();
      onNotice('AI circuit breaker reset to healthy state.', 'success');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not reset circuit breaker', 'error');
    }
  };

  return (
    <div className="space-y-6">
      {/* Protection Policy Mode */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
        <div>
          <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
            Non-Breaking Protection Mode
          </h2>
          <p className="text-sm text-slate-600 dark:text-slate-300 mt-0.5">
            Control how aggressively the firewall blocks requests while keeping core system routes uninterrupted.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          {MODE_OPTIONS.map((item) => {
            const active = config.mode === item.mode;
            return (
              <button
                key={item.mode}
                type="button"
                disabled={!isAdmin}
                onClick={() => applyPatch({ mode: item.mode }, `Switched policy to ${item.title}.`)}
                className={`text-left p-4 rounded-lg border transition-colors disabled:opacity-80 disabled:cursor-default ${
                  active
                    ? 'border-blue-600 dark:border-blue-500 bg-blue-50/40 dark:bg-blue-950/40'
                    : 'border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    {item.title}
                  </span>
                  {active && (
                    <span className="text-xs font-semibold text-blue-700 dark:text-blue-400">
                      Active
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-300 mt-2 leading-relaxed">
                  {item.description}
                </p>
              </button>
            );
          })}
        </div>
      </section>

      {/* Fail-Open Circuit Breaker & Emergency Bypass */}
      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Fail-Open Circuit Breaker
              </h3>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Guarantees your application stays online if AI inspection slows down or hits rate limits.
              </p>
            </div>
            <span
              className={`text-xs font-semibold whitespace-nowrap ${
                circuitBreaker.status === 'closed'
                  ? 'text-emerald-700 dark:text-emerald-400'
                  : 'text-amber-700 dark:text-amber-400'
              }`}
            >
              {circuitBreaker.status === 'closed' ? 'Healthy (Closed)' : 'Tripped (Open)'}
            </span>
          </div>

          <div className="space-y-3 pt-2 border-t border-slate-100 dark:border-slate-800 text-xs">
            <label className="flex items-center justify-between gap-4 cursor-pointer">
              <div>
                <div className="font-medium text-slate-900 dark:text-slate-100">
                  Fail-Open on AI Timeout or Error
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  Pass unmatched traffic safely via deterministic rules if AI fails.
                </div>
              </div>
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={config.failOpenOnAiError}
                onChange={(e) =>
                  applyPatch(
                    { failOpenOnAiError: e.target.checked },
                    e.target.checked ? 'Fail-open safeguard enabled.' : 'Fail-closed mode enabled.'
                  )
                }
                className="h-4 w-4 accent-blue-600 disabled:opacity-60"
              />
            </label>

            <label className="flex items-center justify-between gap-4 cursor-pointer">
              <div>
                <div className="font-medium text-slate-900 dark:text-slate-100">
                  AI Deep Semantic Inspection
                </div>
                <div className="text-slate-500 dark:text-slate-400">
                  Use Gemini to inspect ambiguous payloads beyond deterministic signatures.
                </div>
              </div>
              <input
                type="checkbox"
                disabled={!isAdmin}
                checked={config.aiInspectionEnabled}
                onChange={(e) =>
                  applyPatch(
                    { aiInspectionEnabled: e.target.checked },
                    e.target.checked ? 'AI semantic inspection enabled.' : 'AI inspection paused.'
                  )
                }
                className="h-4 w-4 accent-blue-600 disabled:opacity-60"
              />
            </label>

            <div className="grid grid-cols-2 gap-4 pt-2">
              <div>
                <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  AI Latency Budget (ms)
                </label>
                <select
                  disabled={!isAdmin}
                  value={config.aiTimeoutMs}
                  onChange={(e) =>
                    applyPatch(
                      { aiTimeoutMs: Number(e.target.value) },
                      `AI timeout set to ${e.target.value}ms.`
                    )
                  }
                  className="w-full px-3 py-1.5 font-mono border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60"
                >
                  <option value={1500}>1500ms</option>
                  <option value={2500}>2500ms</option>
                  <option value={5000}>5000ms</option>
                  <option value={7500}>7500ms</option>
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Rate Limit (req / min / IP)
                </label>
                <select
                  disabled={!isAdmin}
                  value={config.rateLimitPerMinute}
                  onChange={(e) =>
                    applyPatch(
                      { rateLimitPerMinute: Number(e.target.value) },
                      `Rate limit updated to ${e.target.value} req/min.`
                    )
                  }
                  className="w-full px-3 py-1.5 font-mono border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 disabled:opacity-60"
                >
                  <option value={30}>30 req/min</option>
                  <option value={60}>60 req/min</option>
                  <option value={120}>120 req/min</option>
                  <option value={300}>300 req/min</option>
                  <option value={1000}>1000 req/min</option>
                </select>
              </div>
            </div>

            {circuitBreaker.status === 'open' && (
              <div className="pt-2 flex items-center justify-between gap-3 bg-amber-50 dark:bg-amber-950/50 border border-amber-200 dark:border-amber-800 rounded-md px-3 py-2">
                <span className="text-amber-900 dark:text-amber-200">
                  Circuit breaker open ({Math.ceil(circuitBreaker.cooldownRemainingMs / 1000)}s remaining).
                </span>
                <button
                  type="button"
                  onClick={handleResetBreaker}
                  className="inline-flex items-center gap-1.5 px-3 py-1 text-xs font-medium bg-white dark:bg-slate-900 border border-amber-300 dark:border-amber-700 rounded text-amber-900 dark:text-amber-200 hover:bg-amber-100 dark:hover:bg-amber-900/40"
                >
                  <RefreshCw className="h-3 w-3" />
                  Reset Now
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Anti-Lockout & Emergency Bypass */}
        <div className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Anti-Lockout &amp; Emergency Controls
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Hardcoded safeguards that ensure the firewall can never break administrative access or health checks.
            </p>
          </div>

          <div className="p-4 border border-slate-200 dark:border-slate-800 rounded-md bg-slate-50 dark:bg-slate-950 flex items-center justify-between gap-4">
            <div className="text-xs">
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                Emergency Safe Bypass
              </div>
              <div className="text-slate-600 dark:text-slate-400 mt-0.5">
                Instantly passes all requests without blocking while keeping the server online.
              </div>
            </div>
            <button
              type="button"
              onClick={handleMaintenanceBypass}
              className={`px-4 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 ${
                config.emergencyBypass
                  ? 'bg-amber-600 text-white border-amber-600 hover:bg-amber-700'
                  : 'bg-white dark:bg-slate-900 text-slate-800 dark:text-slate-200 border-slate-300 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800'
              }`}
            >
              {config.emergencyBypass ? 'Disable Bypass' : 'Enable Bypass'}
            </button>
          </div>

          <div className="space-y-2 text-xs pt-2 border-t border-slate-100 dark:border-slate-800">
            <div className="font-medium text-slate-700 dark:text-slate-300 flex items-center gap-1.5">
              <ShieldCheck className="h-4 w-4 text-emerald-700 dark:text-emerald-400" />
              Always-Exempt System Endpoints
            </div>
            <ul className="space-y-1 font-mono text-slate-700 dark:text-slate-300">
              {config.protectedHealthPaths.map((p) => (
                <li
                  key={p}
                  className="px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded"
                >
                  {p}
                </li>
              ))}
              <li className="px-2.5 py-1.5 bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 rounded">
                /api/firewall/* (Control Plane)
              </li>
            </ul>
          </div>
        </div>
      </section>
    </div>
  );
}
