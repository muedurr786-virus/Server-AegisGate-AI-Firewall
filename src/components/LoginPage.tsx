import { useState, type FormEvent } from 'react';
import { Eye, EyeOff, Lock, Shield, ShieldCheck } from 'lucide-react';
import {
  bootstrapAdminUser,
  loginUser,
  type UserRole,
} from '../lib/firewallApi.ts';
import { ThemeToggle, type ThemeMode } from './ThemeToggle.tsx';

interface LoginPageProps {
  theme: ThemeMode;
  onThemeChange: (theme: ThemeMode) => void;
  needsAdminBootstrap: boolean;
  onAuthenticated: (userId: string, role: UserRole) => void;
}

export function LoginPage({
  theme,
  onThemeChange,
  needsAdminBootstrap,
  onAuthenticated,
}: LoginPageProps) {
  const [userId, setUserId] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    const cleanId = userId.trim();
    if (!cleanId || !password) {
      setError('Enter both your ID and password.');
      return;
    }

    if (needsAdminBootstrap) {
      if (password.length < 8) {
        setError('Admin password must be at least 8 characters long.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      if (needsAdminBootstrap) {
        const res = await bootstrapAdminUser(cleanId, password);
        onAuthenticated(res.userId, res.role);
      } else {
        const res = await loginUser(cleanId, password);
        onAuthenticated(res.userId, res.role);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign in failed.');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 dark:bg-slate-950 dark:text-slate-100 flex flex-col">
      <header className="bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex items-center justify-between gap-8">
        <div className="flex items-center gap-2.5">
          <Shield className="h-5 w-5 text-blue-600 dark:text-blue-400 shrink-0" />
          <span className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
            AegisGate
          </span>
        </div>
        <ThemeToggle theme={theme} onChange={onThemeChange} />
      </header>

      <main className="flex-1 flex items-center justify-center px-6 py-12">
        <div className="max-w-5xl w-full grid grid-cols-1 lg:grid-cols-12 gap-10 items-center">
          {/* Left Role & Protection Overview */}
          <div className="lg:col-span-6 space-y-6">
            <div className="space-y-3">
              <div className="text-xs font-semibold text-blue-700 dark:text-blue-400">
                Real-Time AI Traffic Protection
              </div>
              <h1 className="text-3xl font-bold tracking-tight text-slate-900 dark:text-slate-100 text-balance">
                Role-separated firewall operations and maintenance.
              </h1>
              <p className="text-sm text-slate-600 dark:text-slate-300 leading-relaxed max-w-lg">
                Only administrators can create and provision IDs. Authorized agents sign in with Admin-issued credentials to view live traffic and perform safe maintenance.
              </p>
            </div>

            <div className="border-t border-slate-200 dark:border-slate-800 pt-6 space-y-4 text-xs">
              <div className="flex items-start gap-3">
                <ShieldCheck className="h-4 w-4 text-emerald-700 dark:text-emerald-400 mt-0.5 shrink-0" />
                <div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    Admin-Controlled Provisioning
                  </div>
                  <p className="text-slate-600 dark:text-slate-400 mt-0.5">
                    Public sign-up is disabled. Admins create Agent IDs and passwords from the User Management panel.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-3">
                <ShieldCheck className="h-4 w-4 text-emerald-700 dark:text-emerald-400 mt-0.5 shrink-0" />
                <div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    Agent View &amp; Maintenance Access
                  </div>
                  <p className="text-slate-600 dark:text-slate-400 mt-0.5">
                    Agents can monitor live traffic, inspect payloads, reset the circuit breaker, and toggle emergency bypass without altering policies or user accounts.
                  </p>
                </div>
              </div>
              <div className="flex items-start gap-3">
                <ShieldCheck className="h-4 w-4 text-emerald-700 dark:text-emerald-400 mt-0.5 shrink-0" />
                <div>
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    Non-Breaking Fail-Open Engine
                  </div>
                  <p className="text-slate-600 dark:text-slate-400 mt-0.5">
                    Every login attempt is inspected for injection attacks while legitimate traffic stays online through deterministic fast-path checks.
                  </p>
                </div>
              </div>
            </div>
          </div>

          {/* Right Standalone Login Card */}
          <div className="lg:col-span-6">
            <section className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg p-6 sm:p-8 space-y-5 max-w-md w-full lg:ml-auto">
              <div>
                <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                  {needsAdminBootstrap ? 'Create Primary Admin ID' : 'Sign In'}
                </h2>
                <p className="text-xs text-slate-500 dark:text-slate-400 mt-1 leading-relaxed">
                  {needsAdminBootstrap
                    ? 'Set the primary Admin ID and password (minimum 8 characters). Once created, only this Admin can create Agent IDs.'
                    : 'Enter your Admin or Agent ID and password to continue.'}
                </p>
              </div>

              {error && (
                <div
                  role="alert"
                  className="px-3 py-2 text-xs font-medium text-red-800 dark:text-red-200 bg-red-50 dark:bg-red-950/50 border border-red-200 dark:border-red-900 rounded-md"
                >
                  {error}
                </div>
              )}

              <form onSubmit={handleSubmit} className="space-y-4 text-xs">
                <div>
                  <label htmlFor="login-id" className="block font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    {needsAdminBootstrap ? 'Admin ID' : 'ID'}
                  </label>
                  <input
                    id="login-id"
                    type="text"
                    autoComplete="username"
                    required
                    value={userId}
                    onChange={(e) => setUserId(e.target.value)}
                    placeholder={needsAdminBootstrap ? 'admin' : 'Enter your ID'}
                    className="w-full px-3 py-2 text-sm border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                  />
                </div>

                <div>
                  <label htmlFor="login-password" className="block font-medium text-slate-700 dark:text-slate-300 mb-1.5">
                    Password
                  </label>
                  <div className="relative">
                    <input
                      id="login-password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete={needsAdminBootstrap ? 'new-password' : 'current-password'}
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={needsAdminBootstrap ? 'Minimum 8 characters' : 'Enter your password'}
                      className="w-full pl-3 pr-10 py-2 text-sm border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? 'Hide password' : 'Show password'}
                      className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 p-1"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                </div>

                {needsAdminBootstrap && (
                  <div>
                    <label
                      htmlFor="login-confirm-password"
                      className="block font-medium text-slate-700 dark:text-slate-300 mb-1.5"
                    >
                      Confirm Password
                    </label>
                    <input
                      id="login-confirm-password"
                      type={showPassword ? 'text' : 'password'}
                      autoComplete="new-password"
                      required
                      value={confirmPassword}
                      onChange={(e) => setConfirmPassword(e.target.value)}
                      placeholder="Re-enter password"
                      className="w-full px-3 py-2 text-sm border border-slate-200 dark:border-slate-700 rounded-md bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 dark:placeholder:text-slate-500 focus:outline-none focus:ring-2 focus:ring-blue-600/20 focus:border-blue-600"
                    />
                  </div>
                )}

                <button
                  type="submit"
                  disabled={submitting}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-xs font-medium text-white dark:text-slate-950 bg-slate-900 dark:bg-slate-100 hover:bg-slate-800 dark:hover:bg-white rounded-md transition-colors disabled:opacity-50"
                >
                  <Lock className="h-3.5 w-3.5" />
                  {submitting
                    ? 'Verifying...'
                    : needsAdminBootstrap
                      ? 'Create Admin Account'
                      : 'Sign In'}
                </button>
              </form>
            </section>
          </div>
        </div>
      </main>
    </div>
  );
}
