import type {
  AiInspectionResult,
  CircuitBreakerState,
  FirewallRule,
  FirewallSnapshot,
  ProposedAiRule,
  SystemSafetyConfig,
  ThreatCategory,
  TrafficEvent,
} from '../shared/firewallTypes.ts';

export type UserRole = 'admin' | 'agent';

export interface AuthStatusResponse {
  authenticated: boolean;
  userId: string | null;
  role: UserRole | null;
  needsAdminBootstrap: boolean;
}

export interface ManagedUser {
  id: string;
  role: UserRole;
  authorized: boolean;
  createdAt: string;
  createdBy: string;
}

let sessionToken: string | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

function authHeaders(extra?: Record<string, string>): Record<string, string> {
  const headers: Record<string, string> = { ...(extra || {}) };
  if (sessionToken) {
    headers.Authorization = `Bearer ${sessionToken}`;
  }
  return headers;
}

async function handleJson<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && unauthorizedHandler) {
    unauthorizedHandler();
  }
  if (!res.ok) {
    const message =
      (data && typeof data.error === 'string' && data.error) ||
      (data && typeof data.message === 'string' && data.message) ||
      `Request failed (${res.status})`;
    throw new Error(message);
  }
  return data as T;
}

export async function fetchAuthStatus(): Promise<AuthStatusResponse> {
  const res = await fetch('/api/auth/status', { headers: authHeaders() });
  return handleJson<AuthStatusResponse>(res);
}

export async function bootstrapAdminUser(
  id: string,
  password: string
): Promise<{ token: string; userId: string; role: UserRole }> {
  const res = await fetch('/api/auth/bootstrap-admin', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, password }),
  });
  const data = await handleJson<{ token: string; userId: string; role: UserRole }>(res);
  sessionToken = data.token;
  return data;
}

export async function loginUser(
  id: string,
  password: string
): Promise<{ token: string; userId: string; role: UserRole }> {
  const res = await fetch('/api/auth/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ id, password }),
  });
  const data = await handleJson<{ token: string; userId: string; role: UserRole }>(res);
  sessionToken = data.token;
  return data;
}

export async function logoutUser(): Promise<void> {
  try {
    if (sessionToken) {
      await fetch('/api/auth/logout', {
        method: 'POST',
        headers: authHeaders(),
      });
    }
  } finally {
    sessionToken = null;
  }
}

export async function fetchManagedUsers(): Promise<{ users: ManagedUser[] }> {
  const res = await fetch('/api/admin/users', { headers: authHeaders() });
  return handleJson<{ users: ManagedUser[] }>(res);
}

export async function createManagedUser(payload: {
  id: string;
  password: string;
  role: UserRole;
  authorized?: boolean;
}): Promise<{ user: ManagedUser }> {
  const res = await fetch('/api/admin/users', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  return handleJson<{ user: ManagedUser }>(res);
}

export async function updateManagedUser(
  id: string,
  patch: { authorized?: boolean; password?: string }
): Promise<{ user: ManagedUser }> {
  const res = await fetch(`/api/admin/users/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(patch),
  });
  return handleJson<{ user: ManagedUser }>(res);
}

export async function deleteManagedUser(id: string): Promise<void> {
  const res = await fetch(`/api/admin/users/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: authHeaders(),
  });
  await handleJson<{ deleted: boolean }>(res);
}

export async function downloadSourceZip(): Promise<void> {
  const res = await fetch('/api/admin/export-source.zip', {
    headers: authHeaders(),
  });
  if (res.status === 401 && unauthorizedHandler) {
    unauthorizedHandler();
  }
  if (!res.ok) {
    const data = await res.json().catch(() => ({}));
    const msg =
      (data && typeof data.error === 'string' && data.error) ||
      `Download failed (${res.status})`;
    throw new Error(msg);
  }
  const blob = await res.blob();
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = 'aegisgate-firewall-source.zip';
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}

export async function fetchFirewallSnapshot(): Promise<FirewallSnapshot> {
  const res = await fetch('/api/firewall/snapshot', {
    headers: authHeaders(),
  });
  return handleJson<FirewallSnapshot>(res);
}

export function subscribeFirewallStream(handlers: {
  onSnapshot: (snapshot: FirewallSnapshot) => void;
  onTraffic: (payload: {
    event: TrafficEvent;
    stats: FirewallSnapshot['stats'];
    circuitBreaker: FirewallSnapshot['circuitBreaker'];
  }) => void;
  onError?: (err: Error) => void;
}): () => void {
  const controller = new AbortController();

  (async () => {
    try {
      const res = await fetch('/api/firewall/stream', {
        headers: authHeaders({ Accept: 'text/event-stream' }),
        signal: controller.signal,
      });
      if (res.status === 401) {
        if (unauthorizedHandler) unauthorizedHandler();
        return;
      }
      if (!res.ok || !res.body) {
        throw new Error(`Stream connection failed (${res.status})`);
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (!controller.signal.aborted) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let splitIndex = buffer.indexOf('\n\n');
        while (splitIndex !== -1) {
          const block = buffer.slice(0, splitIndex);
          buffer = buffer.slice(splitIndex + 2);
          splitIndex = buffer.indexOf('\n\n');

          let eventName = 'message';
          const dataLines: string[] = [];
          for (const line of block.split('\n')) {
            if (line.startsWith(':')) continue;
            if (line.startsWith('event:')) {
              eventName = line.slice(6).trim();
            } else if (line.startsWith('data:')) {
              dataLines.push(line.slice(5).trim());
            }
          }
          if (dataLines.length === 0) continue;

          try {
            const parsed = JSON.parse(dataLines.join('\n'));
            if (eventName === 'snapshot') {
              handlers.onSnapshot(parsed as FirewallSnapshot);
            } else if (eventName === 'traffic') {
              handlers.onTraffic(parsed);
            }
          } catch {
            // Ignore malformed SSE JSON payload
          }
        }
      }
    } catch (err) {
      if (!controller.signal.aborted && handlers.onError) {
        handlers.onError(err instanceof Error ? err : new Error('SSE stream disconnected'));
      }
    }
  })();

  return () => {
    controller.abort();
  };
}

export async function toggleMaintenanceBypass(
  emergencyBypass: boolean
): Promise<{ config: SystemSafetyConfig }> {
  const res = await fetch('/api/firewall/maintenance/bypass', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ emergencyBypass }),
  });
  return handleJson<{ config: SystemSafetyConfig }>(res);
}

export async function updateFirewallConfig(
  patch: Partial<SystemSafetyConfig>
): Promise<{ config: SystemSafetyConfig }> {
  const res = await fetch('/api/firewall/config', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(patch),
  });
  return handleJson<{ config: SystemSafetyConfig }>(res);
}

export async function resetCircuitBreaker(): Promise<{ circuitBreaker: CircuitBreakerState }> {
  const res = await fetch('/api/firewall/circuit-breaker/reset', {
    method: 'POST',
    headers: authHeaders(),
  });
  return handleJson<{ circuitBreaker: CircuitBreakerState }>(res);
}

export async function createFirewallRule(payload: {
  name: string;
  category: ThreatCategory;
  pattern: string;
  target: 'all' | 'path' | 'query' | 'body' | 'headers';
  action: 'block' | 'allow' | 'monitor';
  description: string;
  source: 'ai' | 'custom';
}): Promise<{ rule: FirewallRule }> {
  const res = await fetch('/api/firewall/rules', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  return handleJson<{ rule: FirewallRule }>(res);
}

export async function toggleFirewallRule(
  id: string,
  enabled: boolean
): Promise<{ rule: FirewallRule }> {
  const res = await fetch(`/api/firewall/rules/${encodeURIComponent(id)}`, {
    method: 'PATCH',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ enabled }),
  });
  return handleJson<{ rule: FirewallRule }>(res);
}

export async function deleteFirewallRule(id: string): Promise<void> {
  const res = await fetch(`/api/firewall/rules/${encodeURIComponent(id)}`, {
    method: 'DELETE',
    headers: authHeaders(),
  });
  await handleJson<{ deleted: boolean }>(res);
}

export async function addIpToList(
  ip: string,
  list: 'allowlist' | 'blocklist'
): Promise<void> {
  const res = await fetch('/api/firewall/ip-list', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ ip, list }),
  });
  await handleJson<{ ok: boolean }>(res);
}

export async function removeIpFromList(ip: string): Promise<void> {
  const res = await fetch(`/api/firewall/ip-list?ip=${encodeURIComponent(ip)}`, {
    method: 'DELETE',
    headers: authHeaders(),
  });
  await handleJson<{ ok: boolean }>(res);
}

export async function undoBlockedEvent(
  eventId: string
): Promise<{ ok: boolean; message: string }> {
  const res = await fetch('/api/firewall/undo', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ eventId }),
  });
  return handleJson<{ ok: boolean; message: string }>(res);
}

export async function generateAiRule(prompt: string): Promise<{
  proposed: ProposedAiRule;
  regexValid: boolean;
  regexError?: string;
}> {
  const res = await fetch('/api/firewall/ai/generate-rule', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify({ prompt }),
  });
  return handleJson(res);
}

export async function inspectPayloadWithAi(payload: {
  method: string;
  path: string;
  query: string;
  body: string;
  sourceIp: string;
}): Promise<{ result: AiInspectionResult; latencyMs: number }> {
  const res = await fetch('/api/firewall/ai/inspect', {
    method: 'POST',
    headers: authHeaders({ 'Content-Type': 'application/json' }),
    body: JSON.stringify(payload),
  });
  return handleJson(res);
}

export interface ProbeSpec {
  id: string;
  label: string;
  kind: 'legitimate' | 'threat';
  method: 'GET' | 'POST';
  endpoint: string;
  body?: Record<string, unknown>;
  simIp: string;
  deepAi?: boolean;
  summary: string;
}

export async function sendProtectedProbe(probe: ProbeSpec): Promise<{
  status: number;
  blocked: boolean;
  data: unknown;
}> {
  const headers: Record<string, string> = {
    'x-sim-source-ip': probe.simIp,
  };
  if (probe.deepAi) {
    headers['x-aegis-deep-ai'] = 'true';
  }
  if (probe.method === 'POST') {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(probe.endpoint, {
    method: probe.method,
    headers,
    body: probe.method === 'POST' ? JSON.stringify(probe.body || {}) : undefined,
  });

  const data = await res.json().catch(() => ({}));
  return {
    status: res.status,
    blocked: res.status === 403,
    data,
  };
}
