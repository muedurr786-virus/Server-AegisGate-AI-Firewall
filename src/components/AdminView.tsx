import { useEffect, useState, type FormEvent } from 'react';
import {
  CheckCircle2,
  Download,
  Eye,
  EyeOff,
  KeyRound,
  ShieldCheck,
  ShieldOff,
  Trash2,
  UserPlus,
} from 'lucide-react';
import type { FirewallMode, FirewallSnapshot } from '../shared/firewallTypes.ts';
import {
  createManagedUser,
  deleteManagedUser,
  downloadSourceZip,
  fetchManagedUsers,
  updateFirewallConfig,
  updateManagedUser,
  type ManagedUser,
  type UserRole,
} from '../lib/firewallApi.ts';

interface AdminViewProps {
  currentUserId: string;
  snapshot: FirewallSnapshot;
  onNavigateTraffic: () => void;
  onNotice: (msg: string, tone?: 'success' | 'error') => void;
}

export function AdminView({
  currentUserId,
  snapshot,
  onNavigateTraffic,
  onNotice,
}: AdminViewProps) {
  const [users, setUsers] = useState<ManagedUser[]>([]);
  const [loading, setLoading] = useState(true);

  const [agentId, setAgentId] = useState('');
  const [agentPassword, setAgentPassword] = useState('');
  const [accountRole, setAccountRole] = useState<UserRole>('agent');
  const [startAuthorized, setStartAuthorized] = useState(true);
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);

  const [resetTargetId, setResetTargetId] = useState<string | null>(null);
  const [resetPassword, setResetPassword] = useState('');
  const [savingReset, setSavingReset] = useState(false);
  const [updatingMode, setUpdatingMode] = useState(false);
  const [downloadingZip, setDownloadingZip] = useState(false);

  useEffect(() => {
    fetchManagedUsers()
      .then((res) => setUsers(res.users))
      .catch((err) => {
        onNotice(err instanceof Error ? err.message : 'Failed to load accounts', 'error');
      })
      .finally(() => setLoading(false));
  }, [onNotice]);

  const agents = users.filter((u) => u.role === 'agent');
  const admins = users.filter((u) => u.role === 'admin');
  const authorizedAgentCount = agents.filter((u) => u.authorized).length;

  const handleAddAccount = async (e: FormEvent) => {
    e.preventDefault();
    const cleanId = agentId.trim();
    if (!cleanId) {
      onNotice('Enter an ID to create the account.', 'error');
      return;
    }
    if (agentPassword.length < 8) {
      onNotice('Password must be at least 8 characters.', 'error');
      return;
    }

    setSubmitting(true);
    try {
      const res = await createManagedUser({
        id: cleanId,
        password: agentPassword,
        role: accountRole,
        authorized: startAuthorized,
      });
      setUsers((prev) => [...prev, res.user]);
      onNotice(
        res.user.role === 'agent'
          ? `Added ${res.user.authorized ? 'authorized' : 'pending'} Agent ID "${res.user.id}".`
          : `Added Admin ID "${res.user.id}".`,
        'success'
      );
      setAgentId('');
      setAgentPassword('');
      setAccountRole('agent');
      setStartAuthorized(true);
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not create ID', 'error');
    } finally {
      setSubmitting(false);
    }
  };

  const handleToggleAuthorization = async (user: ManagedUser) => {
    const nextAuth = !user.authorized;
    try {
      const res = await updateManagedUser(user.id, { authorized: nextAuth });
      setUsers((prev) => prev.map((u) => (u.id === user.id ? res.user : u)));
      onNotice(
        nextAuth
          ? `Authorized "${user.id}" to sign in and run maintenance.`
          : `Revoked authorization for "${user.id}". Active sessions signed out.`,
        'success'
      );
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not update authorization', 'error');
    }
  };

  const handleResetPassword = async (e: FormEvent) => {
    e.preventDefault();
    if (!resetTargetId) return;
    if (resetPassword.length < 8) {
      onNotice('New password must be at least 8 characters.', 'error');
      return;
    }
    setSavingReset(true);
    try {
      await updateManagedUser(resetTargetId, { password: resetPassword });
      onNotice(`Updated password for "${resetTargetId}".`, 'success');
      setResetTargetId(null);
      setResetPassword('');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not update password', 'error');
    } finally {
      setSavingReset(false);
    }
  };

  const handleDeleteUser = async (user: ManagedUser) => {
    try {
      await deleteManagedUser(user.id);
      setUsers((prev) => prev.filter((u) => u.id !== user.id));
      if (resetTargetId === user.id) {
        setResetTargetId(null);
        setResetPassword('');
      }
      onNotice(`Deleted ${user.role} ID "${user.id}".`, 'success');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not delete account', 'error');
    }
  };

  const handleModeChange = async (mode: FirewallMode) => {
    setUpdatingMode(true);
    try {
      await updateFirewallConfig({ mode });
      onNotice(`Firewall protection mode switched to ${mode.toUpperCase()}.`, 'success');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Could not switch mode', 'error');
    } finally {
      setUpdatingMode(false);
    }
  };

  const handleDownloadSourceZip = async () => {
    setDownloadingZip(true);
    try {
      await downloadSourceZip();
      onNotice('Downloaded aegisgate-firewall-source.zip (includes README.md setup guide).', 'success');
    } catch (err) {
      onNotice(err instanceof Error ? err.message : 'Failed to download source ZIP', 'error');
    } finally {
      setDownloadingZip(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Admin Summary & Firewall Quick Control Strip */}
      <section className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800">
        <div className="p-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Authorized Agents
          </div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-emerald-700 dark:text-emerald-400">
            {authorizedAgentCount} / {agents.length}
          </div>
          <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Active view &amp; maintenance IDs
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Admin Accounts
          </div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {admins.length}
          </div>
          <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Full policy &amp; ID control
          </div>
        </div>

        <div className="p-4">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Threats Blocked
          </div>
          <div className="mt-1 text-2xl font-bold font-mono tabular-nums text-red-700 dark:text-red-400">
            {snapshot.stats.blockedCount.toLocaleString()}
          </div>
          <div className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            Out of {snapshot.stats.totalInspected.toLocaleString()} inspected
          </div>
        </div>

        <div className="p-4 flex flex-col justify-between gap-2">
          <div>
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
              Protection Mode
            </div>
            <div className="mt-1 text-sm font-semibold text-slate-900 dark:text-slate-100">
              {snapshot.config.emergencyBypass
                ? 'Emergency Bypass Active'
                : snapshot.config.mode === 'monitor'
                  ? 'Monitor Only (Shadow)'
                  : snapshot.config.mode === 'strict'
                    ? 'Strict Prevention'
                    : 'Safe Enforce'}
            </div>
          </div>
          <div className="flex items-center gap-2">
            <select
              aria-label="Quick protection mode"
              disabled={updatingMode}
              value={snapshot.config.mode}
              onChange={(e) => handleModeChange(e.target.value as FirewallMode)}
              className="flex-1 min-w-0 px-2 py-1 text-xs border border-slate-200 dark:border-slate-700 rounded bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              <option value="enforce">Safe Enforce</option>
              <option value="monitor">Monitor Only</option>
              <option value="strict">Strict Prevention</option>
            </select>
            <button
              type="button"
              onClick={onNavigateTraffic}
              className="px-2.5 py-1 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap shrink-0"
            >
              View Traffic
            </button>
          </div>
        </div>
      </section>

      {/* Add Authorized Agent (or Admin) with ID & Password */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Add Authorized Agent with ID &amp; Password
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-300 mt-0.5">
              Create an Agent ID and password for monitoring and maintenance, or authorize a new Admin ID.
            </p>
          </div>
          <button
            type="button"
            disabled={downloadingZip}
            onClick={handleDownloadSourceZip}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 bg-white dark:bg-slate-950 hover:bg-slate-50 dark:hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
          >
            <Download className="h-3.5 w-3.5" />
            {downloadingZip ? 'Preparing ZIP...' : 'Download Source (.zip)'}
          </button>
        </div>

        <form onSubmit={handleAddAccount} className="grid grid-cols-1 md:grid-cols-12 gap-3 text-xs items-end">
          <div className="md:col-span-3">
            <label htmlFor="admin-add-id" className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Agent / User ID
            </label>
            <input
              id="admin-add-id"
              type="text"
              required
              value={agentId}
              onChange={(e) => setAgentId(e.target.value)}
              placeholder="agent-01"
              className="w-full px-3 py-2 text-sm border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
          </div>

          <div className="md:col-span-3">
            <label htmlFor="admin-add-password" className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Password (min 8 chars)
            </label>
            <div className="relative">
              <input
                id="admin-add-password"
                type={showPassword ? 'text' : 'password'}
                required
                minLength={8}
                value={agentPassword}
                onChange={(e) => setAgentPassword(e.target.value)}
                placeholder="Assign password"
                className="w-full pl-3 pr-9 py-2 text-sm border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
              <button
                type="button"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                className="absolute right-2 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 p-1"
              >
                {showPassword ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>

          <div className="md:col-span-2">
            <label htmlFor="admin-add-role" className="block font-medium text-slate-700 dark:text-slate-300 mb-1">
              Role
            </label>
            <select
              id="admin-add-role"
              value={accountRole}
              onChange={(e) => setAccountRole(e.target.value as UserRole)}
              className="w-full px-3 py-2 text-sm border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              <option value="agent">Authorized Agent</option>
              <option value="admin">Admin</option>
            </select>
          </div>

          <div className="md:col-span-2 flex items-center h-9">
            <label className="inline-flex items-center gap-2 text-slate-700 dark:text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={startAuthorized}
                onChange={(e) => setStartAuthorized(e.target.checked)}
                className="h-4 w-4 accent-blue-600 rounded"
              />
              <span className="font-medium whitespace-nowrap">Authorize now</span>
            </label>
          </div>

          <div className="md:col-span-2">
            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              <UserPlus className="h-3.5 w-3.5" />
              {submitting ? 'Adding...' : 'Add ID'}
            </button>
          </div>
        </form>
      </section>

      {/* Inline Password Reset Form when selected */}
      {resetTargetId && (
        <section className="border border-blue-200 dark:border-blue-900 bg-blue-50/50 dark:bg-blue-950/30 rounded-lg p-4">
          <form onSubmit={handleResetPassword} className="flex flex-wrap items-end gap-3 text-xs">
            <div className="flex-1 min-w-[220px]">
              <label className="block font-medium text-slate-800 dark:text-slate-200 mb-1">
                Set New Password for <span className="font-mono font-semibold">{resetTargetId}</span>
              </label>
              <input
                type="password"
                required
                minLength={8}
                value={resetPassword}
                onChange={(e) => setResetPassword(e.target.value)}
                placeholder="New password (min 8 characters)"
                className="w-full px-3 py-2 text-sm border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>
            <button
              type="submit"
              disabled={savingReset}
              className="px-4 py-2 text-xs font-medium text-white bg-slate-900 dark:bg-slate-100 dark:text-slate-950 hover:bg-slate-800 dark:hover:bg-white rounded-md whitespace-nowrap shrink-0 disabled:opacity-50"
            >
              {savingReset ? 'Saving...' : 'Save Password'}
            </button>
            <button
              type="button"
              onClick={() => {
                setResetTargetId(null);
                setResetPassword('');
              }}
              className="px-3 py-2 text-xs font-medium text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-700 rounded-md hover:bg-white dark:hover:bg-slate-800 whitespace-nowrap shrink-0"
            >
              Cancel
            </button>
          </form>
        </section>
      )}

      {/* Authorized Agents Table */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Authorized Agents ({agents.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Authorize, suspend, reset passwords, or delete Agent IDs. Agents only see monitoring and maintenance views.
            </p>
          </div>
        </div>

        {loading ? (
          <div className="p-6 text-xs text-slate-500 dark:text-slate-400">Loading agent IDs...</div>
        ) : agents.length === 0 ? (
          <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
            No Agent IDs added yet. Use the form above to add an Authorized Agent with an ID and password.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-5">Agent ID</th>
                  <th className="py-2.5 px-3">Access Scope</th>
                  <th className="py-2.5 px-3">Authorization</th>
                  <th className="py-2.5 px-3">Created By</th>
                  <th className="py-2.5 px-5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
                {agents.map((agent) => (
                  <tr key={agent.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-5 font-mono font-medium text-slate-900 dark:text-slate-100">
                      {agent.id}
                    </td>
                    <td className="py-3 px-3 text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      View &amp; Maintenance
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap font-semibold">
                      {agent.authorized ? (
                        <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          Authorized
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400">
                          <ShieldOff className="h-3.5 w-3.5" />
                          Revoked
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-500 dark:text-slate-400">
                      {agent.createdBy}
                    </td>
                    <td className="py-3 px-5">
                      <div className="flex items-center justify-end gap-3">
                        <button
                          type="button"
                          onClick={() => handleToggleAuthorization(agent)}
                          className={`inline-flex items-center gap-1 font-medium whitespace-nowrap shrink-0 ${
                            agent.authorized
                              ? 'text-amber-700 dark:text-amber-400 hover:underline'
                              : 'text-emerald-700 dark:text-emerald-400 hover:underline'
                          }`}
                        >
                          {agent.authorized ? (
                            <>
                              <ShieldOff className="h-3.5 w-3.5" />
                              Revoke
                            </>
                          ) : (
                            <>
                              <ShieldCheck className="h-3.5 w-3.5" />
                              Authorize
                            </>
                          )}
                        </button>

                        <button
                          type="button"
                          onClick={() => {
                            setResetTargetId(agent.id);
                            setResetPassword('');
                          }}
                          className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white font-medium whitespace-nowrap shrink-0"
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                          Password
                        </button>

                        <button
                          type="button"
                          onClick={() => handleDeleteUser(agent)}
                          aria-label={`Delete ${agent.id}`}
                          className="inline-flex items-center gap-1 text-red-700 dark:text-red-400 hover:underline font-medium whitespace-nowrap shrink-0"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                          Delete
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      {/* Admin Accounts Table */}
      <section className="border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Administrator Accounts ({admins.length})
          </h3>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/60 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">Admin ID</th>
                <th className="py-2.5 px-3">Source</th>
                <th className="py-2.5 px-3">Created</th>
                <th className="py-2.5 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800 text-xs">
              {admins.map((admin) => {
                const isSelf = admin.id.toLowerCase() === currentUserId.toLowerCase();
                const isEnv = admin.createdBy === 'environment-secret';
                return (
                  <tr key={admin.id} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-5 font-mono font-medium text-slate-900 dark:text-slate-100">
                      {admin.id}
                      {isSelf && (
                        <span className="ml-2 text-slate-500 dark:text-slate-400 font-sans">
                          (you)
                        </span>
                      )}
                    </td>
                    <td className="py-3 px-3 font-mono text-slate-600 dark:text-slate-300">
                      {admin.createdBy}
                    </td>
                    <td className="py-3 px-3 font-mono tabular-nums text-slate-500 dark:text-slate-400">
                      {new Date(admin.createdAt).toLocaleDateString()}
                    </td>
                    <td className="py-3 px-5 text-right">
                      {!isSelf && !isEnv ? (
                        <div className="inline-flex items-center gap-3">
                          <button
                            type="button"
                            onClick={() => {
                              setResetTargetId(admin.id);
                              setResetPassword('');
                            }}
                            className="inline-flex items-center gap-1 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white font-medium whitespace-nowrap shrink-0"
                          >
                            <KeyRound className="h-3.5 w-3.5" />
                            Password
                          </button>
                          <button
                            type="button"
                            onClick={() => handleDeleteUser(admin)}
                            aria-label={`Delete ${admin.id}`}
                            className="inline-flex items-center gap-1 text-red-700 dark:text-red-400 hover:underline font-medium whitespace-nowrap shrink-0"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                            Delete
                          </button>
                        </div>
                      ) : (
                        <span className="text-slate-400 dark:text-slate-500">Primary Protected</span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
