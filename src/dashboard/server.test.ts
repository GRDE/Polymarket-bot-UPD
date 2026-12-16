import { describe, it, expect, afterEach } from 'vitest';
import type { AddressInfo } from 'net';
import WebSocket from 'ws';
import { startDashboard, stopDashboard, dashboardEmitter } from './server.js';
import { hashSecret } from './auth.js';

describe('dashboard server security & 2-user RBAC', () => {
  afterEach(async () => {
    dashboardEmitter.removeAllListeners('command');
    await stopDashboard();
  });

  async function startTestServer() {
    const adminHash = hashSecret('admin-secret-123');
    const viewerHash = hashSecret('viewer-secret-456');
    const srv = startDashboard({
      port: 0,
      host: '127.0.0.1',
      users: `owner:admin:${adminHash},partner:readonly:${viewerHash}`,
    });
    if (!srv.listening) {
      await new Promise<void>((resolve, reject) => {
        srv.once('listening', () => resolve());
        srv.once('error', reject);
      });
    }
    const addr = srv.address() as AddressInfo;
    return { baseUrl: `http://127.0.0.1:${addr.port}`, wsUrl: `ws://127.0.0.1:${addr.port}` };
  }

  async function login(baseUrl: string, username: string, secret: string) {
    const res = await fetch(`${baseUrl}/api/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, secret }),
    });
    const cookie = res.headers.get('set-cookie')?.split(';')[0] ?? '';
    return { res, cookie, setCookieHeader: res.headers.get('set-cookie') ?? '' };
  }

  it('sets strict security headers and blocks unauthenticated API + ?token= queries', async () => {
    const { baseUrl } = await startTestServer();

    const health = await fetch(`${baseUrl}/health`);
    expect(health.status).toBe(200);
    expect(health.headers.get('x-frame-options')).toBe('DENY');
    expect(health.headers.get('x-content-type-options')).toBe('nosniff');
    expect(health.headers.get('referrer-policy')).toBe('no-referrer');
    expect(health.headers.get('content-security-policy')).toContain("frame-ancestors 'none'");

    const unauth = await fetch(`${baseUrl}/api/status?token=admin-secret-123`);
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get('cache-control')).toBe('no-store');
  });

  it('rejects static path traversal attempts', async () => {
    const { baseUrl } = await startTestServer();
    const res = await fetch(`${baseUrl}/..%2fpackage.json`);
    expect(res.status).toBe(403);
  });

  it('authenticates via HttpOnly SameSite=Strict cookie and enforces admin vs readonly WS RBAC', async () => {
    const { baseUrl, wsUrl } = await startTestServer();

    const adminLogin = await login(baseUrl, 'owner', 'admin-secret-123');
    expect(adminLogin.res.status).toBe(200);
    expect(adminLogin.setCookieHeader).toContain('HttpOnly');
    expect(adminLogin.setCookieHeader).toContain('SameSite=Strict');

    const statusRes = await fetch(`${baseUrl}/api/status`, {
      headers: { Cookie: adminLogin.cookie },
    });
    expect(statusRes.status).toBe(200);

    // Unauthenticated WS upgrade must be rejected
    await expect(
      new Promise<void>((resolve, reject) => {
        const ws = new WebSocket(wsUrl);
        ws.on('open', () => reject(new Error('should not open')));
        ws.on('unexpected-response', (_req, res) => {
          expect(res.statusCode).toBe(401);
          resolve();
        });
        ws.on('error', () => {});
      })
    ).resolves.toBeUndefined();

    // Readonly user connects, gets full state, but command is blocked with error message
    const viewerLogin = await login(baseUrl, 'partner', 'viewer-secret-456');
    expect(viewerLogin.res.status).toBe(200);

    const emittedCommands: Array<{ command: string; actor?: string }> = [];
    dashboardEmitter.on('command', (c) => emittedCommands.push(c));

    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(wsUrl, {
        headers: { Cookie: viewerLogin.cookie, Origin: baseUrl },
      });
      ws.on('open', () => {
        ws.send(JSON.stringify({ type: 'command', command: 'panicSell', payload: {} }));
      });
      ws.on('message', (raw) => {
        const msg = JSON.parse(raw.toString());
        if (msg.type === 'error') {
          expect(String(msg.payload)).toContain('readonly');
          ws.close();
          resolve();
        }
      });
      ws.on('error', reject);
    });
    expect(emittedCommands).toHaveLength(0);

    // Admin user command succeeds with actor attribution
    await new Promise<void>((resolve, reject) => {
      const ws = new WebSocket(wsUrl, {
        headers: { Cookie: adminLogin.cookie, Origin: baseUrl },
      });
      dashboardEmitter.once('command', (c) => {
        expect(c.command).toBe('toggleDryRun');
        expect(c.actor).toBe('owner');
        ws.close();
        resolve();
      });
      ws.on('open', () => {
        ws.send(JSON.stringify({ type: 'command', command: 'toggleDryRun', payload: { enabled: true } }));
      });
      ws.on('error', reject);
    });
  });

  it('rate-limits repeated bad logins with HTTP 429', async () => {
    const { baseUrl } = await startTestServer();
    for (let i = 0; i < 5; i++) {
      const bad = await login(baseUrl, 'owner', 'wrong');
      expect(bad.res.status).toBe(401);
    }
    const throttled = await login(baseUrl, 'owner', 'admin-secret-123');
    expect(throttled.res.status).toBe(429);
    expect(throttled.res.headers.get('retry-after')).toBeTruthy();
  });
});
