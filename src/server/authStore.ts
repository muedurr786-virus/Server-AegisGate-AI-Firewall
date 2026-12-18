import crypto from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';

export type UserRole = 'admin' | 'agent';

interface StoredUser {
  id: string;
  role: UserRole;
  authorized: boolean;
  tokenVersion: number;
  salt: string;
  passwordHash: string;
  createdAt: string;
  createdBy: string;
}

interface SessionPayload {
  sub: string;
  role: UserRole;
  ver: number;
  iat: number;
  exp: number;
}

export interface AuthenticatedRequest extends Request {
  user?: {
    id: string;
    role: UserRole;
  };
}

const TOKEN_TTL_MS = 8 * 60 * 60 * 1000;
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 10;

const SIGNING_KEY = process.env.SESSION_SECRET?.trim()
  ? Buffer.from(process.env.SESSION_SECRET.trim(), 'utf8')
  : crypto.randomBytes(32);

const users = new Map<string, StoredUser>();
const revokedTokens = new Set<string>();
const loginAttempts = new Map<string, number[]>();

function getEnvAdmin(): { id: string; password: string } | null {
  const id = process.env.ADMIN_ID?.trim() || '';
  const password = process.env.ADMIN_PASSWORD || '';
  if (id.length > 0 && password.length > 0) {
    return { id, password };
  }
  return null;
}

function hasAnyAdmin(): boolean {
  if (getEnvAdmin()) return true;
  for (const u of users.values()) {
    if (u.role === 'admin' && u.authorized) return true;
  }
  return false;
}

function constantTimeStringEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) {
    crypto.timingSafeEqual(bufA, bufA);
    return false;
  }
  return crypto.timingSafeEqual(bufA, bufB);
}

function hashPasswordScrypt(password: string, salt: string): string {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function signToken(userId: string, role: UserRole, tokenVersion: number): string {
  const now = Date.now();
  const payload: SessionPayload = {
    sub: userId,
    role,
    ver: tokenVersion,
    iat: now,
    exp: now + TOKEN_TTL_MS,
  };
  const encoded = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', SIGNING_KEY).update(encoded).digest('base64url');
  return `${encoded}.${sig}`;
}

export function verifyToken(token: string): SessionPayload | null {
  if (revokedTokens.has(token)) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [encoded, sig] = parts;
  if (!encoded || !sig) return null;

  const expectedSig = crypto
    .createHmac('sha256', SIGNING_KEY)
    .update(encoded)
    .digest('base64url');

  if (!constantTimeStringEqual(sig, expectedSig)) {
    return null;
  }

  try {
    const decoded = JSON.parse(
      Buffer.from(encoded, 'base64url').toString('utf8')
    ) as SessionPayload;
    if (
      !decoded ||
      typeof decoded.sub !== 'string' ||
      (decoded.role !== 'admin' && decoded.role !== 'agent') ||
      typeof decoded.ver !== 'number' ||
      typeof decoded.exp !== 'number' ||
      Date.now() > decoded.exp
    ) {
      return null;
    }

    const envAdmin = getEnvAdmin();
    if (envAdmin && constantTimeStringEqual(decoded.sub.toLowerCase(), envAdmin.id.toLowerCase())) {
      return decoded.role === 'admin' ? decoded : null;
    }

    const stored = users.get(decoded.sub.toLowerCase());
    if (!stored || !stored.authorized || stored.tokenVersion !== decoded.ver) {
      return null;
    }

    return decoded;
  } catch {
    return null;
  }
}

function extractBearerToken(req: Request): string | null {
  const header = req.headers.authorization;
  if (typeof header !== 'string' || !header.startsWith('Bearer ')) return null;
  const token = header.slice(7).trim();
  return token.length > 0 ? token : null;
}

function validateUserId(id: unknown): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof id !== 'string') {
    return { ok: false, error: 'ID is required.' };
  }
  const clean = id.trim();
  if (clean.length < 3 || clean.length > 64) {
    return { ok: false, error: 'ID must be between 3 and 64 characters.' };
  }
  if (!/^[a-zA-Z0-9._@-]+$/.test(clean)) {
    return { ok: false, error: 'ID may only contain letters, numbers, ., _, @, and -.' };
  }
  return { ok: true, value: clean };
}

function validatePassword(
  password: unknown
): { ok: true; value: string } | { ok: false; error: string } {
  if (typeof password !== 'string' || password.length < 8 || password.length > 128) {
    return { ok: false, error: 'Password must be between 8 and 128 characters.' };
  }
  return { ok: true, value: password };
}

function isLoginThrottled(ip: string): boolean {
  const cutoff = Date.now() - LOGIN_WINDOW_MS;
  const attempts = (loginAttempts.get(ip) || []).filter((ts) => ts > cutoff);
  loginAttempts.set(ip, attempts);
  return attempts.length >= MAX_LOGIN_ATTEMPTS;
}

function recordFailedAttempt(ip: string): void {
  const cutoff = Date.now() - LOGIN_WINDOW_MS;
  const attempts = (loginAttempts.get(ip) || []).filter((ts) => ts > cutoff);
  attempts.push(Date.now());
  loginAttempts.set(ip, attempts);
}

export function handleGetAuthStatus(req: Request, res: Response): void {
  const token = extractBearerToken(req);
  const payload = token ? verifyToken(token) : null;
  res.json({
    authenticated: Boolean(payload),
    userId: payload ? payload.sub : null,
    role: payload ? payload.role : null,
    needsAdminBootstrap: !hasAnyAdmin(),
  });
}

// One-time bootstrap strictly for creating the initial Admin when none exists yet
export function handleBootstrapAdmin(req: Request, res: Response): void {
  if (hasAnyAdmin()) {
    res.status(409).json({
      error: 'An Admin account already exists. Only an Admin can create new IDs.',
    });
    return;
  }

  const idCheck = validateUserId(req.body?.id);
  if (!idCheck.ok) {
    res.status(400).json({ error: idCheck.error });
    return;
  }
  const pwCheck = validatePassword(req.body?.password);
  if (!pwCheck.ok) {
    res.status(400).json({ error: pwCheck.error });
    return;
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const passwordHash = hashPasswordScrypt(pwCheck.value, salt);

  const adminUser: StoredUser = {
    id: idCheck.value,
    role: 'admin',
    authorized: true,
    tokenVersion: 1,
    salt,
    passwordHash,
    createdAt: new Date().toISOString(),
    createdBy: 'initial-setup',
  };
  users.set(idCheck.value.toLowerCase(), adminUser);

  const token = signToken(adminUser.id, 'admin', adminUser.tokenVersion);
  res.status(201).json({
    token,
    userId: adminUser.id,
    role: 'admin',
  });
}

export function handleLogin(req: Request, res: Response): void {
  const clientIp = req.ip || req.socket.remoteAddress || '127.0.0.1';
  if (isLoginThrottled(clientIp)) {
    res.status(429).json({
      error: 'Too many failed login attempts. Wait 15 minutes before trying again.',
    });
    return;
  }

  const rawId = typeof req.body?.id === 'string' ? req.body.id.trim() : '';
  const rawPassword = typeof req.body?.password === 'string' ? req.body.password : '';
  if (!rawId || !rawPassword) {
    res.status(400).json({ error: 'Both ID and password are required.' });
    return;
  }

  // Env-configured Admin always takes precedence
  const envAdmin = getEnvAdmin();
  if (envAdmin && constantTimeStringEqual(rawId.toLowerCase(), envAdmin.id.toLowerCase())) {
    if (!constantTimeStringEqual(rawPassword, envAdmin.password)) {
      recordFailedAttempt(clientIp);
      res.status(401).json({ error: 'Invalid ID or password.' });
      return;
    }
    loginAttempts.delete(clientIp);
    const token = signToken(envAdmin.id, 'admin', 1);
    res.json({ token, userId: envAdmin.id, role: 'admin' });
    return;
  }

  const stored = users.get(rawId.toLowerCase());
  if (!stored) {
    recordFailedAttempt(clientIp);
    res.status(401).json({ error: 'Invalid ID or password.' });
    return;
  }

  const candidateHash = hashPasswordScrypt(rawPassword, stored.salt);
  if (!constantTimeStringEqual(candidateHash, stored.passwordHash)) {
    recordFailedAttempt(clientIp);
    res.status(401).json({ error: 'Invalid ID or password.' });
    return;
  }

  if (!stored.authorized) {
    res.status(403).json({
      error: 'This account is currently unauthorized. Ask an Admin to authorize access.',
    });
    return;
  }

  loginAttempts.delete(clientIp);
  const token = signToken(stored.id, stored.role, stored.tokenVersion);
  res.json({
    token,
    userId: stored.id,
    role: stored.role,
  });
}

export function handleLogout(req: Request, res: Response): void {
  const token = extractBearerToken(req);
  if (token) {
    revokedTokens.add(token);
  }
  res.json({ ok: true });
}

export function requireSessionAuth(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  const token = extractBearerToken(req);
  const payload = token ? verifyToken(token) : null;
  if (!payload) {
    res.status(401).json({ error: 'Authentication required. Please sign in with your ID and password.' });
    return;
  }
  req.user = { id: payload.sub, role: payload.role };
  next();
}

export function requireAdminRole(
  req: AuthenticatedRequest,
  res: Response,
  next: NextFunction
): void {
  if (!req.user) {
    res.status(401).json({ error: 'Authentication required.' });
    return;
  }
  if (req.user.role !== 'admin') {
    res.status(403).json({
      error: 'Admin access required. Agents have view and maintenance permissions only.',
    });
    return;
  }
  next();
}

// -----------------------------------------------------------------------------
// Admin-Only User & Authorized Agent Management Handlers
// -----------------------------------------------------------------------------
function toPublicUser(u: StoredUser) {
  return {
    id: u.id,
    role: u.role,
    authorized: u.authorized,
    createdAt: u.createdAt,
    createdBy: u.createdBy,
  };
}

export function handleListUsers(_req: AuthenticatedRequest, res: Response): void {
  const list = Array.from(users.values()).map(toPublicUser);

  const envAdmin = getEnvAdmin();
  if (envAdmin && !users.has(envAdmin.id.toLowerCase())) {
    list.unshift({
      id: envAdmin.id,
      role: 'admin',
      authorized: true,
      createdAt: new Date().toISOString(),
      createdBy: 'environment-secret',
    });
  }

  res.json({ users: list });
}

export function handleAdminCreateUser(req: AuthenticatedRequest, res: Response): void {
  const idCheck = validateUserId(req.body?.id);
  if (!idCheck.ok) {
    res.status(400).json({ error: idCheck.error });
    return;
  }
  const pwCheck = validatePassword(req.body?.password);
  if (!pwCheck.ok) {
    res.status(400).json({ error: pwCheck.error });
    return;
  }

  const role: UserRole = req.body?.role === 'admin' ? 'admin' : 'agent';
  const authorized = req.body?.authorized !== false;
  const key = idCheck.value.toLowerCase();
  const envAdmin = getEnvAdmin();

  if (users.has(key) || (envAdmin && envAdmin.id.toLowerCase() === key)) {
    res.status(409).json({ error: 'An account with this ID already exists.' });
    return;
  }

  const salt = crypto.randomBytes(16).toString('hex');
  const passwordHash = hashPasswordScrypt(pwCheck.value, salt);

  const created: StoredUser = {
    id: idCheck.value,
    role,
    authorized,
    tokenVersion: 1,
    salt,
    passwordHash,
    createdAt: new Date().toISOString(),
    createdBy: req.user?.id || 'admin',
  };
  users.set(key, created);

  res.status(201).json({
    user: toPublicUser(created),
  });
}

export function handleAdminUpdateUser(req: AuthenticatedRequest, res: Response): void {
  const targetId = String(req.params.id || '').trim();
  const key = targetId.toLowerCase();
  const target = users.get(key);

  if (!targetId || !target) {
    res.status(404).json({ error: 'User account not found.' });
    return;
  }

  const { authorized, password } = req.body || {};

  if (typeof authorized === 'boolean') {
    if (!authorized && req.user && req.user.id.toLowerCase() === key) {
      res.status(400).json({ error: 'You cannot revoke your own active Admin account.' });
      return;
    }
    if (!authorized && target.role === 'admin') {
      let activeAdminCount = getEnvAdmin() ? 1 : 0;
      for (const u of users.values()) {
        if (u.role === 'admin' && u.authorized) activeAdminCount += 1;
      }
      if (activeAdminCount <= 1) {
        res.status(400).json({ error: 'Cannot revoke the last active Admin account.' });
        return;
      }
    }
    target.authorized = authorized;
    if (!authorized) {
      target.tokenVersion += 1;
    }
  }

  if (typeof password === 'string' && password.length > 0) {
    const pwCheck = validatePassword(password);
    if (!pwCheck.ok) {
      res.status(400).json({ error: pwCheck.error });
      return;
    }
    const salt = crypto.randomBytes(16).toString('hex');
    target.salt = salt;
    target.passwordHash = hashPasswordScrypt(pwCheck.value, salt);
    target.tokenVersion += 1;
  }

  res.json({ user: toPublicUser(target) });
}

export function handleAdminDeleteUser(req: AuthenticatedRequest, res: Response): void {
  const targetId = String(req.params.id || '').trim();
  const key = targetId.toLowerCase();

  if (!targetId || !users.has(key)) {
    res.status(404).json({ error: 'User account not found.' });
    return;
  }
  if (req.user && req.user.id.toLowerCase() === key) {
    res.status(400).json({ error: 'You cannot delete your own active Admin account.' });
    return;
  }

  const target = users.get(key)!;
  if (target.role === 'admin') {
    let adminCount = getEnvAdmin() ? 1 : 0;
    for (const u of users.values()) {
      if (u.role === 'admin' && u.authorized) adminCount += 1;
    }
    if (adminCount <= 1) {
      res.status(400).json({ error: 'Cannot remove the last remaining Admin account.' });
      return;
    }
  }

  users.delete(key);
  res.json({ deleted: true });
}
