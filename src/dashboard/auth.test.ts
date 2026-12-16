import { describe, it, expect } from 'vitest';
import {
  DashboardAuthManager,
  hashSecret,
  verifySecret,
  parseDashboardUsers,
  MAX_DASHBOARD_USERS,
  LOGIN_RATE_LIMIT_MAX_ATTEMPTS,
} from './auth.js';

describe('dashboard auth', () => {
  it('hashes and verifies secrets with scrypt using constant-time comparison', () => {
    const h = hashSecret('super-secret-256bit-key');
    expect(h.startsWith('scrypt$')).toBe(true);
    expect(verifySecret('super-secret-256bit-key', h)).toBe(true);
    expect(verifySecret('wrong-key', h)).toBe(false);
    expect(verifySecret('', h)).toBe(false);
  });

  it('enforces a strict maximum of 2 dashboard users', () => {
    const h1 = hashSecret('k1');
    const h2 = hashSecret('k2');
    const h3 = hashSecret('k3');

    const users = parseDashboardUsers(`alice:admin:${h1},bob:readonly:${h2}`);
    expect(users).toHaveLength(2);
    expect(MAX_DASHBOARD_USERS).toBe(2);

    expect(() =>
      parseDashboardUsers(`alice:admin:${h1},bob:readonly:${h2},charlie:readonly:${h3}`)
    ).toThrow(/at most 2/);
  });

  it('rejects duplicate usernames and invalid roles', () => {
    const h1 = hashSecret('k1');
    expect(() => parseDashboardUsers(`alice:admin:${h1},Alice:readonly:${h1}`)).toThrow(/Duplicate/);
    expect(() => parseDashboardUsers(`alice:superadmin:${h1}`)).toThrow(/Invalid dashboard role/);
  });

  it('evicts prior session when the same user logs in again (1 session per user)', () => {
    const h1 = hashSecret('alice-secret');
    const h2 = hashSecret('bob-secret');
    const mgr = new DashboardAuthManager({
      users: `alice:admin:${h1},bob:readonly:${h2}`,
      sessionTtlMs: 60_000,
    });

    const alice = mgr.authenticate('alice', 'alice-secret')!;
    expect(alice).toBeTruthy();
    const s1 = mgr.createSession(alice, 1_000);
    const s2 = mgr.createSession(alice, 2_000);

    expect(mgr.getSession(s1.id, 2_500)).toBeNull();
    expect(mgr.getSession(s2.id, 2_500)?.username).toBe('alice');
  });

  it('expires sessions after TTL', () => {
    const h1 = hashSecret('alice-secret');
    const mgr = new DashboardAuthManager({
      users: `alice:admin:${h1}`,
      sessionTtlMs: 1_000,
    });
    const alice = mgr.authenticate('alice', 'alice-secret')!;
    const s = mgr.createSession(alice, 10_000);
    expect(mgr.getSession(s.id, 10_500)).not.toBeNull();
    expect(mgr.getSession(s.id, 11_000)).toBeNull();
  });

  it('rate-limits after 5 failed login attempts', () => {
    const h1 = hashSecret('alice-secret');
    const mgr = new DashboardAuthManager({ users: `alice:admin:${h1}` });

    for (let i = 0; i < LOGIN_RATE_LIMIT_MAX_ATTEMPTS; i++) {
      expect(mgr.checkRateLimit('127.0.0.1', 1000 + i).allowed).toBe(true);
      mgr.recordLoginFailure('127.0.0.1', 1000 + i);
    }

    const blocked = mgr.checkRateLimit('127.0.0.1', 2000);
    expect(blocked.allowed).toBe(false);
    expect(blocked.retryAfterSec).toBeGreaterThan(0);

    mgr.clearLoginFailures('127.0.0.1');
    expect(mgr.checkRateLimit('127.0.0.1', 2000).allowed).toBe(true);
  });

  it('supports legacy DASHBOARD_TOKEN as a single admin account', () => {
    const mgr = new DashboardAuthManager({ legacyToken: 'legacy-secret-xyz' });
    expect(mgr.isEnabled()).toBe(true);
    expect(mgr.authenticate('', 'legacy-secret-xyz')?.role).toBe('admin');
    expect(mgr.authenticate('admin', 'legacy-secret-xyz')?.username).toBe('admin');
    expect(mgr.authenticate('admin', 'wrong')).toBeNull();
  });
});
