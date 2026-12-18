import { useState, type FormEvent } from 'react';
import { Plus, Sparkles, Trash2 } from 'lucide-react';
import type {
  FirewallRule,
  ProposedAiRule,
  SystemSafetyConfig,
  ThreatCategory,
} from '../shared/firewallTypes.ts';
import {
  addIpToList,
  createFirewallRule,
  deleteFirewallRule,
  generateAiRule,
  removeIpFromList,
  toggleFirewallRule,
} from '../lib/firewallApi.ts';

interface RulesViewProps {
  rules: FirewallRule[];
  config: SystemSafetyConfig;
  aiConfigured: boolean;
  isAdmin: boolean;
  onNotice: (msg: string, tone?: 'success' | 'error') => void;
}

const THREAT_CATEGORIES: ThreatCategory[] = [
  'SQL_INJECTION',
  'XSS',
  'PATH_TRAVERSAL',
  'COMMAND_INJECTION',
  'SSRF',
  'PROTOTYPE_POLLUTION',
  'PROMPT_INJECTION',
  'AI_ANOMALY',
  'NONE',
];

export function RulesView({ rules, config, aiConfigured, isAdmin, onNotice }: RulesViewProps) {
  const [aiPrompt, setAiPrompt] = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [proposal, setProposal] = useState<{
    proposed: ProposedAiRule;
    regexValid: boolean;
    regexError?: string;
  } | null>(null);

  const [customOpen, setCustomOpen] = useState(false);
  const [ruleName, setRuleName] = useState('');
  const [rulePattern, setRulePattern] = useState('');
  const [ruleCategory, setRuleCategory] = useState<ThreatCategory>('AI_ANOMALY');
  const [ruleTarget, setRuleTarget] = useState<'all' | 'path' | 'query' | 'body' | 'headers'>('all');
  const [ruleAction, setRuleAction] = useState<'block' | 'allow' | 'monitor'>('block');
  const [ruleDescription, setRuleDescription] = useState('');

  const [ipInput, setIpInput] = useState('');
  const [ipListType, setIpListType] = useState<'allowlist' | 'blocklist'>('allowlist');

  const handleGenerateAiRule = async (e: FormEvent) => {
    e.preventDefault();
    if (!aiPrompt.trim()) return;
    setAiLoading(true);
    try {
      const res = await generateAiRule(aiPrompt);
      setProposal(res);
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Failed to generate AI rule', 'error');
    } finally {
      setAiLoading(false);
    }
  };

  const handleActivateProposal = async () => {
    if (!proposal || !proposal.regexValid) return;
    try {
      await createFirewallRule({
        ...proposal.proposed,
        source: 'ai',
      });
      onNotice(`Activated AI rule "${proposal.proposed.name}".`, 'success');
      setProposal(null);
      setAiPrompt('');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not activate rule', 'error');
    }
  };

  const handleCreateCustomRule = async (e: FormEvent) => {
    e.preventDefault();
    try {
      await createFirewallRule({
        name: ruleName,
        category: ruleCategory,
        pattern: rulePattern,
        target: ruleTarget,
        action: ruleAction,
        description: ruleDescription,
        source: 'custom',
      });
      onNotice(`Added rule "${ruleName}".`, 'success');
      setRuleName('');
      setRulePattern('');
      setRuleDescription('');
      setCustomOpen(false);
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Invalid rule pattern', 'error');
    }
  };

  const handleToggleRule = async (rule: FirewallRule) => {
    try {
      await toggleFirewallRule(rule.id, !rule.enabled);
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Failed to update rule', 'error');
    }
  };

  const handleDeleteRule = async (rule: FirewallRule) => {
    try {
      await deleteFirewallRule(rule.id);
      onNotice(`Removed rule "${rule.name}".`, 'success');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Cannot remove rule', 'error');
    }
  };

  const handleAddIp = async (e: FormEvent) => {
    e.preventDefault();
    if (!ipInput.trim()) return;
    try {
      await addIpToList(ipInput.trim(), ipListType);
      onNotice(`Added ${ipInput.trim()} to ${ipListType}.`, 'success');
      setIpInput('');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not update IP list', 'error');
    }
  };

  const handleRemoveIp = async (ip: string) => {
    try {
      await removeIpFromList(ip);
      onNotice(`Removed ${ip} from IP lists.`, 'success');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not remove IP', 'error');
    }
  };

  return (
    <div className="space-y-6">
      {!isAdmin && (
        <div className="px-4 py-3 text-xs font-medium text-slate-700 dark:text-slate-300 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg">
          Agent view-only mode: you can inspect active rules and IP lists. Only an Admin can create, toggle, or delete rules.
        </div>
      )}

      {/* AI Rule Synthesizer (Admin only) */}
      {isAdmin && (
        <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              AI Firewall Rule Synthesizer
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-300 mt-0.5">
              Describe an attack pattern or false-positive route in plain language. The AI drafts a ReDoS-validated rule you can review before enabling.
            </p>
          </div>
          {!aiConfigured && (
            <span className="text-xs font-medium text-amber-700 dark:text-amber-400 whitespace-nowrap shrink-0">
              Requires GEMINI_API_KEY in Secrets
            </span>
          )}
        </div>

        <form onSubmit={handleGenerateAiRule} className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={aiPrompt}
            onChange={(e) => setAiPrompt(e.target.value)}
            placeholder="Example: Block requests containing Base64-encoded /etc/passwd or curl pipe to bash"
            className="flex-1 px-3 py-2 text-sm border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
          />
          <button
            type="submit"
            disabled={aiLoading || !aiConfigured || aiPrompt.trim().length < 5}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <Sparkles className="h-3.5 w-3.5" />
            {aiLoading ? 'Synthesizing...' : 'Draft Rule with AI'}
          </button>
        </form>

        {proposal && (
          <div className="border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 rounded-md p-4 space-y-3 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="font-semibold text-sm text-slate-900 dark:text-slate-100">
                {proposal.proposed.name}
              </div>
              <div className="text-slate-600 dark:text-slate-400 font-mono">
                {proposal.proposed.action.toUpperCase()} · {proposal.proposed.target} · {proposal.proposed.category}
              </div>
            </div>
            <div className="font-mono text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded px-3 py-2 break-all">
              {proposal.proposed.pattern}
            </div>
            <p className="text-slate-600 dark:text-slate-300">{proposal.proposed.explanation}</p>
            {!proposal.regexValid && (
              <p className="text-red-700 dark:text-red-400 font-medium">
                Safety check rejected pattern: {proposal.regexError}
              </p>
            )}
            <div className="flex items-center gap-3 pt-1">
              <button
                type="button"
                disabled={!proposal.regexValid}
                onClick={handleActivateProposal}
                className="px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 hover:bg-slate-800 dark:hover:bg-white rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                Activate Rule
              </button>
              <button
                type="button"
                onClick={() => setProposal(null)}
                className="px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                Discard
              </button>
            </div>
          </div>
        )}
        </section>
      )}

      {/* Active Rules Table */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Active Inspection Rules ({rules.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Allow rules execute before block rules so trusted exceptions always take priority.
            </p>
          </div>
          {isAdmin && (
            <button
              type="button"
              onClick={() => setCustomOpen((v) => !v)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 dark:text-slate-200 bg-white dark:bg-slate-950 border border-slate-300 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              <Plus className="h-3.5 w-3.5" />
              Add Custom Rule
            </button>
          )}
        </div>

        {customOpen && (
          <form
            onSubmit={handleCreateCustomRule}
            className="p-5 bg-slate-50 dark:bg-slate-950/60 border-b border-slate-200 dark:border-slate-800 grid grid-cols-1 md:grid-cols-2 gap-4 text-xs"
          >
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Rule Name
              </label>
              <input
                type="text"
                required
                value={ruleName}
                onChange={(e) => setRuleName(e.target.value)}
                placeholder="Allow Partner Webhook"
                className="w-full px-3 py-2 border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Regex Pattern (ReDoS-checked)
              </label>
              <input
                type="text"
                required
                value={rulePattern}
                onChange={(e) => setRulePattern(e.target.value)}
                placeholder="^/api/protected/orders$"
                className="w-full px-3 py-2 font-mono border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="grid grid-cols-3 gap-2">
              <div>
                <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Action
                </label>
                <select
                  value={ruleAction}
                  onChange={(e) => setRuleAction(e.target.value as 'block' | 'allow' | 'monitor')}
                  className="w-full px-2 py-2 border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                >
                  <option value="block">Block</option>
                  <option value="monitor">Monitor</option>
                  <option value="allow">Allow</option>
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Target
                </label>
                <select
                  value={ruleTarget}
                  onChange={(e) =>
                    setRuleTarget(e.target.value as 'all' | 'path' | 'query' | 'body' | 'headers')
                  }
                  className="w-full px-2 py-2 border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                >
                  <option value="all">All</option>
                  <option value="path">Path</option>
                  <option value="query">Query</option>
                  <option value="body">Body</option>
                  <option value="headers">Headers</option>
                </select>
              </div>
              <div>
                <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Category
                </label>
                <select
                  value={ruleCategory}
                  onChange={(e) => setRuleCategory(e.target.value as ThreatCategory)}
                  className="w-full px-2 py-2 border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                >
                  {THREAT_CATEGORIES.map((cat) => (
                    <option key={cat} value={cat}>
                      {cat}
                    </option>
                  ))}
                </select>
              </div>
            </div>
            <div>
              <label className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
                Description
              </label>
              <input
                type="text"
                value={ruleDescription}
                onChange={(e) => setRuleDescription(e.target.value)}
                placeholder="Reason this rule exists"
                className="w-full px-3 py-2 border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <div className="md:col-span-2 flex items-center gap-3">
              <button
                type="submit"
                className="px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 hover:bg-slate-800 dark:hover:bg-white rounded-md"
              >
                Save Rule
              </button>
              <button
                type="button"
                onClick={() => setCustomOpen(false)}
                className="px-4 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 rounded-md"
              >
                Cancel
              </button>
            </div>
          </form>
        )}

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">Rule</th>
                <th className="py-2.5 px-3">Action</th>
                <th className="py-2.5 px-3">Target</th>
                <th className="py-2.5 px-3 text-right">Hits</th>
                <th className="py-2.5 px-5 text-right">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
              {rules.map((rule) => (
                <tr key={rule.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                  <td className="py-3 px-5 max-w-md">
                    <div className="font-medium text-slate-900 dark:text-slate-100">{rule.name}</div>
                    <div className="text-slate-500 dark:text-slate-400 mt-0.5">
                      {rule.category} · {rule.source} ·{' '}
                      <span className="font-mono text-slate-600 dark:text-slate-300 break-all">
                        {rule.pattern.slice(0, 72)}
                        {rule.pattern.length > 72 ? '...' : ''}
                      </span>
                    </div>
                  </td>
                  <td className="py-3 px-3 whitespace-nowrap font-medium">
                    <span
                      className={
                        rule.action === 'block'
                          ? 'text-red-700 dark:text-red-400'
                          : rule.action === 'allow'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-amber-700 dark:text-amber-400'
                      }
                    >
                      {rule.action.toUpperCase()}
                    </span>
                  </td>
                  <td className="py-3 px-3 font-mono text-slate-600 dark:text-slate-300 whitespace-nowrap">
                    {rule.target}
                  </td>
                  <td className="py-3 px-3 font-mono tabular-nums text-right text-slate-700 dark:text-slate-300">
                    {rule.hits}
                  </td>
                  <td className="py-3 px-5 text-right whitespace-nowrap">
                    {isAdmin ? (
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => handleToggleRule(rule)}
                          className={`px-3 py-1 rounded border text-xs font-medium transition-colors ${
                            rule.enabled
                              ? 'border-emerald-300 dark:border-emerald-800 bg-emerald-50 dark:bg-emerald-950/60 text-emerald-800 dark:text-emerald-300 hover:bg-emerald-100 dark:hover:bg-emerald-900/60'
                              : 'border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-600 dark:text-slate-400 hover:bg-slate-50 dark:hover:bg-slate-800'
                          }`}
                        >
                          {rule.enabled ? 'Enabled' : 'Disabled'}
                        </button>
                        {rule.source !== 'builtin' && (
                          <button
                            type="button"
                            onClick={() => handleDeleteRule(rule)}
                            aria-label={`Delete ${rule.name}`}
                            className="p-1.5 text-slate-400 hover:text-red-700 dark:hover:text-red-400 transition-colors"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </button>
                        )}
                      </div>
                    ) : (
                      <span
                        className={`text-xs font-medium ${
                          rule.enabled
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-slate-500 dark:text-slate-400'
                        }`}
                      >
                        {rule.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      {/* IP Allowlist & Blocklist */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            IP Allowlist &amp; Blocklist
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Loopback addresses (127.0.0.1 / ::1) are protected by anti-lockout rules and cannot be blocklisted.
          </p>
        </div>

        {isAdmin && (
          <form onSubmit={handleAddIp} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="e.g. 203.0.113.77"
              className="flex-1 px-3 py-2 text-sm font-mono border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <select
              value={ipListType}
              onChange={(e) => setIpListType(e.target.value as 'allowlist' | 'blocklist')}
              className="px-3 py-2 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              <option value="allowlist">Trusted Allowlist</option>
              <option value="blocklist">Permanent Blocklist</option>
            </select>
            <button
              type="submit"
              className="px-4 py-2 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 hover:bg-slate-800 dark:hover:bg-white rounded-md whitespace-nowrap shrink-0"
            >
              Add IP
            </button>
          </form>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-6 pt-2 border-t border-slate-100 dark:border-slate-800 text-xs">
          <div className="space-y-2">
            <div className="font-semibold text-emerald-700 dark:text-emerald-400">
              Trusted Allowlist ({config.ipAllowlist.length})
            </div>
            {config.ipAllowlist.length === 0 ? (
              <p className="text-slate-500 dark:text-slate-400">No IPs explicitly allowlisted.</p>
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md">
                {config.ipAllowlist.map((ip) => (
                  <li key={ip} className="px-3 py-2 flex items-center justify-between">
                    <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {ip}
                    </span>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => handleRemoveIp(ip)}
                        className="text-slate-500 dark:text-slate-400 hover:text-red-700 dark:hover:text-red-400 font-medium"
                      >
                        Remove
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>

          <div className="space-y-2">
            <div className="font-semibold text-red-700 dark:text-red-400">
              Blocked IPs ({config.ipBlocklist.length})
            </div>
            {config.ipBlocklist.length === 0 ? (
              <p className="text-slate-500 dark:text-slate-400">
                No IPs currently on the static blocklist.
              </p>
            ) : (
              <ul className="divide-y divide-slate-100 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-md">
                {config.ipBlocklist.map((ip) => (
                  <li key={ip} className="px-3 py-2 flex items-center justify-between">
                    <span className="font-mono tabular-nums text-slate-900 dark:text-slate-100">
                      {ip}
                    </span>
                    {isAdmin && (
                      <button
                        type="button"
                        onClick={() => handleRemoveIp(ip)}
                        className="text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 font-medium"
                      >
                        Unblock
                      </button>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
