/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */
import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  Cpu,
  ListFilter,
  LogOut,
  Shield,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import type { FirewallSnapshot } from './shared/firewallTypes.ts';
import {
  fetchAuthStatus,
  fetchFirewallSnapshot,
  logoutUser,
  sendProtectedProbe,
  setUnauthorizedHandler,
  subscribeFirewallStream,
  toggleMaintenanceBypass,
  type AuthStatusResponse,
  type UserRole,
} from './lib/firewallApi.ts';
import { LiveTrafficView, TRAFFIC_PROBES } from './components/LiveTrafficView.tsx';
import { RulesView } from './components/RulesView.tsx';
import { SafetyView } from './components/SafetyView.tsx';
import { AiInspectorView } from './components/AiInspectorView.tsx';
import { AdminView } from './components/AdminView.tsx';
import { LoginPage } from './components/LoginPage.tsx';
import { ThemeToggle, type ThemeMode } from './components/ThemeToggle.tsx';

type NavTab = 'admin' | 'traffic' | 'rules' | 'safety' | 'inspector';

function getInitialTheme(): ThemeMode {
  if (typeof document !== 'undefined' && document.documentElement.classList.contains('dark')) {
    return 'dark';
  }
  return 'light';
}

export default function App() {
  const [theme, setTheme] = useState<ThemeMode>(getInitialTheme);
  const [authStatus, setAuthStatus] = useState<AuthStatusResponse | null>(null);
  const [signedInUserId, setSignedInUserId] = useState<string | null>(null);
  const [userRole, setUserRole] = useState<UserRole | null>(null);
  const [activeTab, setActiveTab] = useState<NavTab>('traffic');
  const [snapshot, setSnapshot] = useState<FirewallSnapshot | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [notice, setNotice] = useState<{ text: string; tone: 'success' | 'error' } | null>(null);
  const [autoPulse, setAutoPulse] = useState(false);

  const handleThemeChange = useCallback((nextTheme: ThemeMode) => {
    setTheme(nextTheme);
    document.documentElement.classList.toggle('dark', nextTheme === 'dark');
    try {
      localStorage.setItem('aegis_theme', nextTheme);
    } catch {
      // Ignore storage failures
    }
  }, []);

  const showNotice = useCallback((text: string, tone: 'success' | 'error' = 'success') => {
    setNotice({ text, tone });
  }, []);

  useEffect(() => {
    if (!notice) return;
    const t = setTimeout(() => setNotice(null), 4500);
    return () => clearTimeout(t);
  }, [notice]);

  const refreshAuth = useCallback(() => {
    fetchAuthStatus()
      .then((status) => {
        setAuthStatus(status);
        if (status.authenticated && status.userId && status.role) {
          setSignedInUserId(status.userId);
          setUserRole(status.role);
          setActiveTab(status.role === 'admin' ? 'admin' : 'traffic');
        } else {
          setSignedInUserId(null);
          setUserRole(null);
          setSnapshot(null);
          setAutoPulse(false);
        }
      })
      .catch(() => {
        setSignedInUserId(null);
        setUserRole(null);
      });
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      setSignedInUserId(null);
      setUserRole(null);
      setSnapshot(null);
      setAutoPulse(false);
      refreshAuth();
    });

    refreshAuth();
    return () => setUnauthorizedHandler(null);
  }, [refreshAuth]);

  useEffect(() => {
    if (!authStatus) return;
    if (!signedInUserId && window.location.pathname !== '/login') {
      window.history.replaceState(null, '', '/login');
    } else if (signedInUserId && window.location.pathname === '/login') {
      window.history.replaceState(null, '', '/');
    }
  }, [authStatus, signedInUserId]);

  useEffect(() => {
    if (!signedInUserId) return;
    let active = true;

    fetchFirewallSnapshot()
      .then((data) => {
        if (active) {
          setSnapshot(data);
          setLoadError(null);
        }
      })
      .catch((err) => {
        if (active) {
          setLoadError(err instanceof Error ? err.message : 'Unable to reach firewall service');
        }
      });

    const unsubscribe = subscribeFirewallStream({
      onSnapshot: (parsed) => {
        if (!active) return;
        setSnapshot(parsed);
        setLoadError(null);
      },
      onTraffic: (payload) => {
        if (!active) return;
        setSnapshot((prev) => {
          if (!prev) return prev;
          const deduped = prev.recentEvents.filter((ev) => ev.id !== payload.event.id);
          return {
            ...prev,
            stats: payload.stats,
            circuitBreaker: payload.circuitBreaker,
            recentEvents: [payload.event, ...deduped].slice(0, 80),
          };
        });
      },
      onError: (err) => {
        if (active) {
          setLoadError(err.message);
        }
      },
    });

    return () => {
      active = false;
      unsubscribe();
    };
  }, [signedInUserId]);

  useEffect(() => {
    if (!autoPulse || !signedInUserId) return;
    let index = 0;
    const interval = setInterval(() => {
      const benign = TRAFFIC_PROBES.filter((p) => p.kind === 'legitimate');
      const threats = TRAFFIC_PROBES.filter((p) => p.kind === 'threat' && !p.deepAi);
      const pick =
        index % 3 === 2
          ? threats[(index >> 1) % threats.length]
          : benign[index % benign.length];
      index += 1;
      sendProtectedProbe(pick).catch(() => {});
    }, 2200);

    return () => clearInterval(interval);
  }, [autoPulse, signedInUserId]);

  const handleEmergencyToggle = async () => {
    if (!snapshot) return;
    const nextBypass = !snapshot.config.emergencyBypass;
    try {
      await toggleMaintenanceBypass(nextBypass);
      showNotice(
        nextBypass
          ? 'Emergency Safe Bypass enabled — all traffic passing uninterrupted.'
          : 'Emergency Bypass disabled — firewall protection active.',
        'success'
      );
    } catch (err) {
      showNotice(err instanceof Error ? err.message : 'Failed to toggle bypass', 'error');
    }
  };

  const handleLogout = async () => {
    setAutoPulse(false);
    await logoutUser();
    setSignedInUserId(null);
    setUserRole(null);
    setSnapshot(null);
    setActiveTab('traffic');
    window.history.pushState(null, '', '/login');
    refreshAuth();
  };

  if (!authStatus) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex items-center justify-center p-6">
        <div className="w-full max-w-md h-48 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
      </div>
    );
  }

  if (!signedInUserId || !userRole) {
    return (
      <LoginPage
        theme={theme}
        onThemeChange={handleThemeChange}
        needsAdminBootstrap={authStatus.needsAdminBootstrap}
        onAuthenticated={(userId, role) => {
          setSignedInUserId(userId);
          setUserRole(role);
          setActiveTab(role === 'admin' ? 'admin' : 'traffic');
          setAuthStatus({
            authenticated: true,
            userId,
            role,
            needsAdminBootstrap: false,
          });
          window.history.pushState(null, '', '/');
        }}
      />
    );
  }

  const isAdmin = userRole === 'admin';

  const navItems: Array<{ id: NavTab; label: string; icon: typeof Activity }> = [
    ...(isAdmin ? [{ id: 'admin' as const, label: 'Admin View', icon: ShieldCheck }] : []),
    { id: 'traffic', label: 'Live Traffic', icon: Activity },
    { id: 'rules', label: 'Protection Rules', icon: ListFilter },
    { id: 'safety', label: 'System Safety', icon: SlidersHorizontal },
    { id: 'inspector', label: 'AI Inspector', icon: Cpu },
  ];

  const activeTabLabel = navItems.find((n) => n.id === activeTab)?.label ?? 'Live Traffic';

  return (
    <div className="min-h-screen flex flex-col lg:flex-row bg-slate-50 dark:bg-slate-950 text-slate-900 dark:text-slate-100">
      {/* Sidebar Navigation */}
      <aside className="w-full lg:w-60 shrink-0 bg-white dark:bg-slate-900 border-b lg:border-b-0 lg:border-r border-slate-200 dark:border-slate-800 flex flex-col justify-between">
        <div className="p-5 space-y-6">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2.5">
              <Shield className="h-5 w-5 text-blue-600 dark:text-blue-400 shrink-0" />
              <span className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
                AegisGate
              </span>
            </div>
            <div className="lg:hidden">
              <ThemeToggle theme={theme} onChange={handleThemeChange} />
            </div>
          </div>

          <nav className="flex lg:flex-col gap-1 overflow-x-auto">
            {navItems.map((item) => {
              const Icon = item.icon;
              const isActive = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`flex items-center gap-2.5 px-3 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                    isActive
                      ? 'bg-slate-100 dark:bg-slate-800 text-slate-900 dark:text-slate-100'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-50 dark:hover:bg-slate-800/60'
                  }`}
                >
                  <Icon className="h-4 w-4 shrink-0" />
                  <span>{item.label}</span>
                </button>
              );
            })}
          </nav>
        </div>

        <div className="p-5 border-t border-slate-200 dark:border-slate-800 text-xs space-y-4">
          <div className="hidden lg:block">
            <ThemeToggle theme={theme} onChange={handleThemeChange} />
          </div>

          {snapshot && (
            <div className="hidden lg:block space-y-1">
              <div className="text-slate-500 dark:text-slate-400">Active Policy</div>
              <div className="font-semibold text-slate-900 dark:text-slate-100">
                {snapshot.config.emergencyBypass
                  ? 'Emergency Bypass'
                  : snapshot.config.mode === 'monitor'
                    ? 'Monitor Only (Shadow)'
                    : snapshot.config.mode === 'strict'
                      ? 'Strict Prevention'
                      : 'Safe Enforce'}
              </div>
              <div className="text-slate-500 dark:text-slate-400">
                {snapshot.config.failOpenOnAiError ? 'Fail-open active' : 'Fail-closed'}
              </div>
            </div>
          )}

          <div className="flex items-center justify-between gap-2 pt-2 lg:border-t border-slate-100 dark:border-slate-800">
            <div className="min-w-0">
              <div className="font-mono text-slate-800 dark:text-slate-200 truncate">
                {signedInUserId}
              </div>
              <div className="text-[11px] text-slate-500 dark:text-slate-400">
                {isAdmin ? 'Admin' : 'Agent · View & Maintenance'}
              </div>
            </div>
            <button
              type="button"
              onClick={handleLogout}
              className="inline-flex items-center gap-1.5 text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white font-medium whitespace-nowrap shrink-0"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span>Sign Out</span>
            </button>
          </div>
        </div>
      </aside>

      {/* Main Workspace */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="bg-white dark:bg-slate-900 border-b border-slate-200 dark:border-slate-800 px-6 py-4 flex items-center justify-between gap-8">
          <div className="text-sm font-medium text-slate-500 dark:text-slate-400 whitespace-nowrap truncate">
            <span>AegisGate</span>
            <span className="mx-2 text-slate-300 dark:text-slate-700">/</span>
            <span className="text-slate-900 dark:text-slate-100 font-semibold">{activeTabLabel}</span>
          </div>

          <button
            type="button"
            disabled={!snapshot}
            onClick={handleEmergencyToggle}
            className={`px-4 py-2 text-xs font-medium rounded-md border transition-colors whitespace-nowrap shrink-0 disabled:opacity-50 ${
              snapshot?.config.emergencyBypass
                ? 'bg-amber-600 text-white border-amber-600 hover:bg-amber-700'
                : 'bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-950 border-slate-900 dark:border-slate-100 hover:bg-slate-800 dark:hover:bg-white'
            }`}
          >
            {snapshot?.config.emergencyBypass ? 'Resume Protection' : 'Emergency Bypass'}
          </button>
        </header>

        <main className="flex-1 p-6 max-w-[1280px] w-full mx-auto space-y-6">
          {notice && (
            <div
              role="status"
              className={`px-4 py-2.5 text-xs font-medium rounded-md border ${
                notice.tone === 'error'
                  ? 'bg-red-50 dark:bg-red-950/50 border-red-200 dark:border-red-900 text-red-800 dark:text-red-200'
                  : 'bg-emerald-50 dark:bg-emerald-950/50 border-emerald-200 dark:border-emerald-900 text-emerald-800 dark:text-emerald-200'
              }`}
            >
              {notice.text}
            </div>
          )}

          {loadError ? (
            <div className="border border-red-200 dark:border-red-900 bg-white dark:bg-slate-900 rounded-lg p-6 text-sm text-red-700 dark:text-red-300">
              {loadError}
            </div>
          ) : !snapshot ? (
            <div className="space-y-4">
              <div className="h-24 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
              <div className="h-64 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-lg animate-pulse" />
            </div>
          ) : (
            <>
              {activeTab === 'traffic' && (
                <LiveTrafficView
                  events={snapshot.recentEvents}
                  stats={snapshot.stats}
                  config={snapshot.config}
                  circuitBreaker={snapshot.circuitBreaker}
                  autoPulse={autoPulse}
                  isAdmin={isAdmin}
                  onToggleAutoPulse={() => setAutoPulse((v) => !v)}
                  onNotice={showNotice}
                />
              )}

              {activeTab === 'rules' && (
                <RulesView
                  rules={snapshot.rules}
                  config={snapshot.config}
                  aiConfigured={snapshot.aiConfigured}
                  isAdmin={isAdmin}
                  onNotice={showNotice}
                />
              )}

              {activeTab === 'safety' && (
                <SafetyView
                  config={snapshot.config}
                  circuitBreaker={snapshot.circuitBreaker}
                  isAdmin={isAdmin}
                  onNotice={showNotice}
                />
              )}

              {activeTab === 'inspector' && (
                <AiInspectorView
                  aiConfigured={snapshot.aiConfigured}
                  onNotice={showNotice}
                />
              )}

              {activeTab === 'admin' && isAdmin && (
                <AdminView
                  currentUserId={signedInUserId}
                  snapshot={snapshot}
                  onNavigateTraffic={() => setActiveTab('traffic')}
                  onNotice={showNotice}
                />
              )}
            </>
          )}
        </main>
      </div>
    </div>
  );
}
