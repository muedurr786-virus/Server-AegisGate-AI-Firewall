import 'dotenv/config';
import express, { type Request, type Response, type NextFunction } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createServer as createViteServer } from 'vite';
import {
  createAegisMiddleware,
  firewallEngine,
  validateSafeRegex,
} from './src/server/firewallEngine.ts';
import {
  generateRuleFromPrompt,
  inspectRequestWithAi,
  isAiKeyConfigured,
} from './src/server/geminiInspector.ts';
import {
  handleAdminCreateUser,
  handleAdminDeleteUser,
  handleAdminUpdateUser,
  handleBootstrapAdmin,
  handleGetAuthStatus,
  handleListUsers,
  handleLogin,
  handleLogout,
  requireAdminRole,
  requireSessionAuth,
} from './src/server/authStore.ts';
import { buildSourceZipBuffer } from './src/server/sourceZip.ts';
import type { ThreatCategory } from './src/shared/firewallTypes.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const PORT = Number(process.env.PORT) || 3000;

async function startServer(): Promise<void> {
  const app = express();
  app.set('trust proxy', 1);

  // Baseline security headers (avoiding X-Frame-Options so AI Studio preview iframe works cleanly)
  app.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    next();
  });

  app.use(express.json({ limit: '256kb' }));

  // Handle malformed JSON payloads gracefully without crashing server
  app.use((err: Error, _req: Request, res: Response, next: NextFunction) => {
    if (err instanceof SyntaxError && 'body' in err) {
      res.status(400).json({ error: 'Malformed JSON payload rejected safely.' });
      return;
    }
    next(err);
  });

  // Always-available health endpoint (anti-lockout protected)
  app.get('/api/health', (_req: Request, res: Response) => {
    res.json({
      status: 'healthy',
      aiConfigured: isAiKeyConfigured(),
      mode: firewallEngine.getSnapshot().config.mode,
      timestamp: new Date().toISOString(),
    });
  });

  // ---------------------------------------------------------------------------
  // Authentication & Admin-Only User Provisioning (/api/auth/*, /api/admin/*)
  // ---------------------------------------------------------------------------
  const aegisGuard = createAegisMiddleware();
  app.get('/api/auth/status', handleGetAuthStatus);
  app.post('/api/auth/bootstrap-admin', aegisGuard, handleBootstrapAdmin);
  app.post('/api/auth/login', aegisGuard, handleLogin);
  app.post('/api/auth/logout', handleLogout);

  app.use('/api/admin', requireSessionAuth, requireAdminRole);
  app.get('/api/admin/users', handleListUsers);
  app.post('/api/admin/users', handleAdminCreateUser);
  app.patch('/api/admin/users/:id', handleAdminUpdateUser);
  app.delete('/api/admin/users/:id', handleAdminDeleteUser);
  app.get('/api/admin/export-source.zip', (_req: Request, res: Response) => {
    const zipBuffer = buildSourceZipBuffer(__dirname);
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="aegisgate-firewall-source.zip"');
    res.setHeader('Cache-Control', 'no-store');
    res.send(zipBuffer);
  });

  // ---------------------------------------------------------------------------
  // Firewall Control Plane API (/api/firewall/*)
  // Agents: read views & safe maintenance (emergency bypass, circuit reset, AI inspect)
  // Admins: full policy, rule creation/deletion, IP blocklists, and undo exceptions
  // ---------------------------------------------------------------------------
  app.use('/api/firewall', requireSessionAuth);
  app.get('/api/firewall/snapshot', (_req: Request, res: Response) => {
    res.json(firewallEngine.getSnapshot());
  });

  app.get('/api/firewall/stream', (req: Request, res: Response) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    res.write(`event: snapshot\ndata: ${JSON.stringify(firewallEngine.getSnapshot())}\n\n`);
    firewallEngine.subscribeSse(res);

    const heartbeat = setInterval(() => {
      try {
        res.write(': keepalive\n\n');
      } catch {
        clearInterval(heartbeat);
      }
    }, 20_000);

    req.on('close', () => {
      clearInterval(heartbeat);
    });
  });

  // Maintenance endpoint available to both Agents and Admins
  app.post('/api/firewall/maintenance/bypass', (req: Request, res: Response) => {
    const { emergencyBypass } = req.body || {};
    if (typeof emergencyBypass !== 'boolean') {
      res.status(400).json({ error: 'Boolean emergencyBypass flag is required.' });
      return;
    }
    const updated = firewallEngine.updateConfig({ emergencyBypass });
    res.json({ config: updated });
  });

  app.post('/api/firewall/config', requireAdminRole, (req: Request, res: Response) => {
    const body = req.body;
    if (!body || typeof body !== 'object') {
      res.status(400).json({ error: 'Invalid configuration payload.' });
      return;
    }
    const updated = firewallEngine.updateConfig(body);
    res.json({ config: updated });
  });

  app.post('/api/firewall/circuit-breaker/reset', (_req: Request, res: Response) => {
    const circuitBreaker = firewallEngine.resetCircuitBreaker();
    res.json({ circuitBreaker });
  });

  app.post('/api/firewall/rules', requireAdminRole, (req: Request, res: Response) => {
    const { name, category, pattern, target, action, description, source } = req.body || {};
    if (typeof name !== 'string' || typeof pattern !== 'string') {
      res.status(400).json({ error: 'Rule name and pattern are required.' });
      return;
    }
    const result = firewallEngine.addRule({
      name,
      category: (category as ThreatCategory) || 'AI_ANOMALY',
      pattern,
      target: ['all', 'path', 'query', 'body', 'headers'].includes(target) ? target : 'all',
      action: ['block', 'allow', 'monitor'].includes(action) ? action : 'block',
      description: typeof description === 'string' ? description : '',
      source: source === 'ai' ? 'ai' : 'custom',
    });

    if (!result.ok) {
      res.status(400).json({ error: result.error });
      return;
    }
    res.status(201).json({ rule: result.rule });
  });

  app.patch('/api/firewall/rules/:id', requireAdminRole, (req: Request, res: Response) => {
    const { enabled } = req.body || {};
    if (typeof enabled !== 'boolean') {
      res.status(400).json({ error: 'Boolean enabled flag is required.' });
      return;
    }
    const updated = firewallEngine.toggleRule(req.params.id, enabled);
    if (!updated) {
      res.status(404).json({ error: 'Rule not found.' });
      return;
    }
    res.json({ rule: updated });
  });

  app.delete('/api/firewall/rules/:id', requireAdminRole, (req: Request, res: Response) => {
    const removed = firewallEngine.deleteRule(req.params.id);
    if (!removed) {
      res.status(400).json({ error: 'Rule cannot be deleted (built-in rules can be toggled off).' });
      return;
    }
    res.json({ deleted: true });
  });

  app.post('/api/firewall/ip-list', requireAdminRole, (req: Request, res: Response) => {
    const { ip, list } = req.body || {};
    if (typeof ip !== 'string' || !ip.trim()) {
      res.status(400).json({ error: 'Valid IP address is required.' });
      return;
    }
    if (list === 'allowlist') {
      firewallEngine.addIpToAllowlist(ip);
      res.json({ ok: true });
      return;
    }
    if (list === 'blocklist') {
      const outcome = firewallEngine.addIpToBlocklist(ip);
      if (!outcome.ok) {
        res.status(400).json({ error: outcome.error });
        return;
      }
      res.json({ ok: true });
      return;
    }
    res.status(400).json({ error: 'List must be allowlist or blocklist.' });
  });

  app.delete('/api/firewall/ip-list', requireAdminRole, (req: Request, res: Response) => {
    const ip = typeof req.query.ip === 'string' ? req.query.ip : '';
    if (!ip) {
      res.status(400).json({ error: 'IP query parameter is required.' });
      return;
    }
    firewallEngine.removeIpFromLists(ip);
    res.json({ ok: true });
  });

  app.post('/api/firewall/undo', requireAdminRole, (req: Request, res: Response) => {
    const { eventId } = req.body || {};
    if (typeof eventId !== 'string' || !eventId) {
      res.status(400).json({ error: 'eventId is required.' });
      return;
    }
    const result = firewallEngine.undoFalsePositive(eventId);
    if (!result.ok) {
      res.status(404).json({ error: result.message });
      return;
    }
    res.json(result);
  });

  // AI Rule Synthesizer (Admin-only)
  app.post('/api/firewall/ai/generate-rule', requireAdminRole, async (req: Request, res: Response) => {
    const { prompt } = req.body || {};
    if (typeof prompt !== 'string' || prompt.trim().length < 5) {
      res.status(400).json({ error: 'Provide a clear description or sample payload (at least 5 characters).' });
      return;
    }
    if (!isAiKeyConfigured()) {
      res.status(503).json({
        error: 'GEMINI_API_KEY is not configured. Add it in Settings > Secrets to generate AI rules.',
      });
      return;
    }

    try {
      const proposed = await generateRuleFromPrompt(prompt.trim());
      const regexValidation = validateSafeRegex(proposed.pattern);
      res.json({
        proposed,
        regexValid: regexValidation.valid,
        regexError: regexValidation.reason,
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Failed to generate AI rule.';
      res.status(502).json({ error: message });
    }
  });

  // Standalone Deep AI Payload Inspector (for testing raw HTTP telemetry without mutating production)
  app.post('/api/firewall/ai/inspect', async (req: Request, res: Response) => {
    const { method, path: reqPath, query, body, sourceIp } = req.body || {};
    if (!isAiKeyConfigured()) {
      res.status(503).json({
        error: 'GEMINI_API_KEY is not configured. Add it in Settings > Secrets to run deep AI inspection.',
      });
      return;
    }
    try {
      const inspection = await inspectRequestWithAi(
        {
          method: typeof method === 'string' ? method : 'POST',
          path: typeof reqPath === 'string' ? reqPath : '/api/protected/orders',
          query: typeof query === 'string' ? query : '',
          body: typeof body === 'string' ? body : JSON.stringify(body ?? ''),
          headersSummary: 'inspector-workbench',
          sourceIp: typeof sourceIp === 'string' ? sourceIp : '203.0.113.42',
        },
        8000
      );
      res.json(inspection);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'AI inspection request failed.';
      res.status(502).json({ error: message });
    }
  });

  // ---------------------------------------------------------------------------
  // Real Protected Application Routes (/api/protected/*)
  // Every request traverses the live AegisGate firewall middleware!
  // ---------------------------------------------------------------------------
  const protectedRouter = express.Router();
  protectedRouter.use(createAegisMiddleware());

  protectedRouter.get('/health', (_req: Request, res: Response) => {
    res.json({ service: 'protected-app', status: 'operational', timestamp: new Date().toISOString() });
  });

  protectedRouter.get('/catalog', (req: Request, res: Response) => {
    const q = typeof req.query.q === 'string' ? req.query.q.slice(0, 80) : '';
    const items = [
      { id: 'SKU-104', name: 'Enterprise Rack Gateway', price: 1290 },
      { id: 'SKU-209', name: 'Zero-Trust Hardware Token', price: 68 },
      { id: 'SKU-312', name: 'Encrypted NVMe Module', price: 340 },
    ].filter((item) => !q || item.name.toLowerCase().includes(q.toLowerCase()));

    res.json({ ok: true, query: q, count: items.length, items });
  });

  protectedRouter.post('/orders', (req: Request, res: Response) => {
    const { item, quantity, customerEmail } = req.body || {};
    res.json({
      ok: true,
      orderId: `ORD-${Math.floor(10000 + Math.random() * 90000)}`,
      item: typeof item === 'string' ? item.slice(0, 64) : 'Standard License',
      quantity: typeof quantity === 'number' ? quantity : 1,
      customerEmail: typeof customerEmail === 'string' ? customerEmail.slice(0, 80) : 'buyer@company.com',
    });
  });

  protectedRouter.get('/files', (req: Request, res: Response) => {
    const name = typeof req.query.name === 'string' ? req.query.name : 'invoice-2026.pdf';
    res.json({
      ok: true,
      filename: path.basename(name),
      sizeBytes: 48210,
      checksum: 'sha256:9f84b2...a1c',
    });
  });

  protectedRouter.post('/webhook-preview', (req: Request, res: Response) => {
    const { targetUrl } = req.body || {};
    res.json({
      ok: true,
      validatedUrl: typeof targetUrl === 'string' ? targetUrl.slice(0, 120) : '',
      reachable: true,
    });
  });

  app.use('/api/protected', protectedRouter);

  // Vite middleware (dev) or static dist serving (prod)
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(__dirname, 'dist');
    if (fs.existsSync(distDir)) {
      app.use(express.static(distDir));
      app.get('*', (_req: Request, res: Response) => {
        res.sendFile(path.join(distDir, 'index.html'));
      });
    }
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AegisGate AI Firewall listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start AegisGate server:', err);
  process.exit(1);
});
