/**
 * Dashboard 2-user authentication & session management.
 *
 * Designed for Hostinger VPS deployment behind a 2-key SSH tunnel:
 * - Supports at most MAX_DASHBOARD_USERS (2) distinct accounts via DASHBOARD_USERS
 *   (`username:role:scrypt$saltHex$hashHex,...`), or 1 legacy admin account via
 *   DASHBOARD_TOKEN (hashed in memory at startup).
 * - Uses scrypt + crypto.timingSafeEqual for secret verification.
 * - Issues 256-bit random HttpOnly; SameSite=Strict session cookies (no ?token= in URL).
 * - Enforces 1 active session per user (max 2 sessions total) and login rate limiting.
 */

import crypto from 'crypto';

export type DashboardRole = 'admin' | 'readonly';

export interface DashboardUserRecord {
  username: string;
  role: DashboardRole;
  hash: string;
}

export interface DashboardSession {
  id: string;
  username: string;
  role: DashboardRole;
  createdAt: number;
  expiresAt: number;
}

export const MAX_DASHBOARD_USERS = 2;
export const SESSION_COOKIE_NAME = 'pm_dash_session';
export const DEFAULT_SESSION_TTL_MS = 12 * 60 * 60 * 1000; // 12 hours
export const LOGIN_RATE_LIMIT_MAX_ATTEMPTS = 5;
export const LOGIN_RATE_LIMIT_WINDOW_MS = 15 * 60 * 1000; // 15 minutes

const USERNAME_RE = /^[a-zA-Z0-9._-]{1,32}$/;
const HEX_RE = /^[0-9a-f]+$/i;
const SCRYPT_PARAMS = { N: 16384, r: 8, p: 1 };

/**
 * Hash a secret with scrypt and a 16-byte random salt.
 */
export function hashSecret(secret: string): string {
  if (!secret) {
    throw new Error('Secret must not be empty');
  }
  const salt = crypto.randomBytes(16);
  const derived = crypto.scryptSync(secret, salt, 64, SCRYPT_PARAMS);
  return `scrypt$${salt.toString('hex')}$${derived.toString('hex')}`;
}

/**
 * Verify a candidate secret against a stored `scrypt$...` or `sha256$...` hash
 * using constant-time buffer comparison.
 */
export function verifySecret(secret: string, storedHash: string): boolean {
  if (!secret || !storedHash) return false;
  const parts = storedHash.split('$');
  if (parts.length !== 3) return false;

  const [alg, saltHex, expectedHex] = parts;
  if (!saltHex || !expectedHex || !HEX_RE.test(saltHex) || !HEX_RE.test(expectedHex)) {
    return false;
  }
  if (saltHex.length % 2 !== 0 || expectedHex.length % 2 !== 0) {
    return false;
  }

  const salt = Buffer.from(saltHex, 'hex');
  const expected = Buffer.from(expectedHex, 'hex');

  let actual: Buffer;
  if (alg === 'scrypt') {
    if (expected.length !== 64) return false;
    actual = crypto.scryptSync(secret, salt, expected.length, SCRYPT_PARAMS);
  } else if (alg === 'sha256') {
    if (expected.length !== 32) return false;
    actual = crypto.createHash('sha256').update(salt).update(secret).digest();
  } else {
    return false;
  }

  if (actual.length !== expected.length) return false;
  return crypto.timingSafeEqual(actual, expected);
}

function isValidStoredHash(hash: string): boolean {
  const parts = hash.split('$');
  if (parts.length !== 3) return false;
  const [alg, saltHex, digestHex] = parts;
  if (!HEX_RE.test(saltHex) || !HEX_RE.test(digestHex)) return false;
  if (saltHex.length < 16 || saltHex.length % 2 !== 0) return false;
  if (alg === 'scrypt') return digestHex.length === 128;
  if (alg === 'sha256') return digestHex.length === 64;
  return false;
}

/**
 * Parse DASHBOARD_USERS (`username:role:hash,username2:role2:hash2`) or fall back
 * to legacy DASHBOARD_TOKEN as a single `admin` account hashed at startup.
 */
export function parseDashboardUsers(raw?: string, legacyToken?: string): DashboardUserRecord[] {
  const trimmedRaw = raw?.trim();
  if (trimmedRaw) {
    const entries = trimmedRaw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);

    if (entries.length > MAX_DASHBOARD_USERS) {
      throw new Error(
        `DASHBOARD_USERS supports at most ${MAX_DASHBOARD_USERS} users (got ${entries.length})`
      );
    }

    const seen = new Set<string>();
    const users: DashboardUserRecord[] = [];

    for (const entry of entries) {
      const idx1 = entry.indexOf(':');
      const idx2 = idx1 >= 0 ? entry.indexOf(':', idx1 + 1) : -1;
      if (idx1 <= 0 || idx2 <= idx1 + 1) {
        throw new Error(`Invalid DASHBOARD_USERS entry (expected username:role:hash): ${entry.slice(0, 24)}`);
      }
      const username = entry.slice(0, idx1).trim();
      const role = entry.slice(idx1 + 1, idx2).trim();
      const hash = entry.slice(idx2 + 1).trim();

      if (!USERNAME_RE.test(username)) {
        throw new Error(`Invalid dashboard username "${username}"`);
      }
      if (role !== 'admin' && role !== 'readonly') {
        throw new Error(`Invalid dashboard role "${role}" for "${username}" (must be admin or readonly)`);
      }
      if (!isValidStoredHash(hash)) {
        throw new Error(`Invalid hash format for dashboard user "${username}"`);
      }
      const key = username.toLowerCase();
      if (seen.has(key)) {
        throw new Error(`Duplicate dashboard username "${username}"`);
      }
      seen.add(key);
      users.push({ username, role, hash });
    }

    return users;
  }

  const trimmedToken = legacyToken?.trim();
  if (trimmedToken) {
    return [
      {
        username: 'admin',
        role: 'admin',
        hash: hashSecret(trimmedToken),
      },
    ];
  }

  return [];
}

export class DashboardAuthManager {
  private readonly users: DashboardUserRecord[];
  private readonly sessions = new Map<string, DashboardSession>();
  private readonly failedAttempts = new Map<string, number[]>();
  private readonly sessionTtlMs: number;

  constructor(opts: { users?: string; legacyToken?: string; sessionTtlMs?: number } = {}) {
    this.users = parseDashboardUsers(opts.users, opts.legacyToken);
    this.sessionTtlMs = opts.sessionTtlMs ?? DEFAULT_SESSION_TTL_MS;
  }

  isEnabled(): boolean {
    return this.users.length > 0;
  }

  userCount(): number {
    return this.users.length;
  }

  isLegacySingleAdmin(): boolean {
    return this.users.length === 1 && this.users[0].username === 'admin';
  }

  checkRateLimit(key: string, now: number = Date.now()): { allowed: boolean; retryAfterSec?: number } {
    const timestamps = this.pruneAttempts(key, now);
    if (timestamps.length < LOGIN_RATE_LIMIT_MAX_ATTEMPTS) {
      return { allowed: true };
    }
    const oldest = timestamps[0];
    const retryAfterSec = Math.max(1, Math.ceil((oldest + LOGIN_RATE_LIMIT_WINDOW_MS - now) / 1000));
    return { allowed: false, retryAfterSec };
  }

  recordLoginFailure(key: string, now: number = Date.now()): void {
    const timestamps = this.pruneAttempts(key, now);
    timestamps.push(now);
    this.failedAttempts.set(key, timestamps);
  }

  clearLoginFailures(key: string): void {
    this.failedAttempts.delete(key);
  }

  authenticate(username: string, secret: string): DashboardUserRecord | null {
    if (!this.isEnabled() || !secret) return null;
    const normalizedUser = username.trim().toLowerCase();

    // Backward-compatible single-token login when username is omitted
    if (!normalizedUser && this.isLegacySingleAdmin()) {
      return verifySecret(secret, this.users[0].hash) ? this.users[0] : null;
    }

    const user = this.users.find((u) => u.username.toLowerCase() === normalizedUser);
    if (!user) {
      // Burn scrypt work even on unknown username to reduce username timing leaks
      verifySecret(secret, this.users[0].hash);
      return null;
    }

    return verifySecret(secret, user.hash) ? user : null;
  }

  /**
   * Create a new 256-bit session ID and evict any existing session for the same
   * username (enforces max 1 active session per user, max 2 total).
   */
  createSession(user: DashboardUserRecord, now: number = Date.now()): DashboardSession {
    for (const [id, existing] of this.sessions.entries()) {
      if (existing.username.toLowerCase() === user.username.toLowerCase() || existing.expiresAt <= now) {
        this.sessions.delete(id);
      }
    }

    const id = crypto.randomBytes(32).toString('base64url');
    const session: DashboardSession = {
      id,
      username: user.username,
      role: user.role,
      createdAt: now,
      expiresAt: now + this.sessionTtlMs,
    };
    this.sessions.set(id, session);
    return session;
  }

  getSession(sessionId: string | undefined, now: number = Date.now()): DashboardSession | null {
    if (!sessionId) return null;
    const session = this.sessions.get(sessionId);
    if (!session) return null;
    if (session.expiresAt <= now) {
      this.sessions.delete(sessionId);
      return null;
    }
    return session;
  }

  revokeSession(sessionId: string | undefined): void {
    if (sessionId) {
      this.sessions.delete(sessionId);
    }
  }

  parseCookieHeader(cookieHeader?: string): string | undefined {
    if (!cookieHeader) return undefined;
    const parts = cookieHeader.split(';');
    for (const part of parts) {
      const eq = part.indexOf('=');
      if (eq <= 0) continue;
      const name = part.slice(0, eq).trim();
      if (name === SESSION_COOKIE_NAME) {
        const val = part.slice(eq + 1).trim();
        try {
          return decodeURIComponent(val);
        } catch {
          return val;
        }
      }
    }
    return undefined;
  }

  buildSessionCookie(sessionId: string, secure: boolean, maxAgeSec: number = Math.floor(this.sessionTtlMs / 1000)): string {
    const parts = [
      `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionId)}`,
      'HttpOnly',
      'SameSite=Strict',
      'Path=/',
      `Max-Age=${maxAgeSec}`,
    ];
    if (secure) parts.push('Secure');
    return parts.join('; ');
  }

  buildClearCookie(secure: boolean): string {
    const parts = [
      `${SESSION_COOKIE_NAME}=`,
      'HttpOnly',
      'SameSite=Strict',
      'Path=/',
      'Max-Age=0',
    ];
    if (secure) parts.push('Secure');
    return parts.join('; ');
  }

  private pruneAttempts(key: string, now: number): number[] {
    const existing = this.failedAttempts.get(key) ?? [];
    const cutoff = now - LOGIN_RATE_LIMIT_WINDOW_MS;
    const valid = existing.filter((ts) => ts > cutoff);
    if (valid.length === 0) {
      this.failedAttempts.delete(key);
    } else if (valid.length !== existing.length) {
      this.failedAttempts.set(key, valid);
    }
    return valid;
  }
}
