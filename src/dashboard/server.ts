/**
 * Dashboard Server - HTTP + WebSocket server for real-time monitoring
 *
 * Security hardening (Hostinger VPS 2 / 2-user SSH-tunnel ready):
 * - Binds 127.0.0.1 by default (override with `host` or DASHBOARD_HOST).
 * - Supports 2-user scrypt authentication via DASHBOARD_USERS (`user:role:hash,...`)
 *   or legacy single-admin DASHBOARD_TOKEN, issuing HttpOnly; SameSite=Strict cookies.
 * - Rejects ?token= in URL query strings so secrets never enter browser history or logs.
 * - Sets CSP, X-Frame-Options, nosniff, Referrer-Policy, Permissions-Policy headers.
 * - Enforces login rate limiting, WS maxPayload (16 KB), max 4 WS connections,
 *   static path traversal defense, and admin vs readonly RBAC on WS commands.
 */

import http from 'http';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import { WebSocketServer, WebSocket } from 'ws';
import { dashboardEmitter } from './state-emitter.js';
import type { WebSocketMessage } from './types.js';
import { loadHistory, getSession } from './session-history.js';
import { DashboardAuthManager, type DashboardRole } from './auth.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

let server: http.Server | null = null;
let wss: WebSocketServer | null = null;
let stateListener: ((state: any) => void) | null = null;
let logListener: ((entry: any) => void) | null = null;
let configListener: ((config: any) => void) | null = null;

export interface DashboardOptions {
  port?: number;
  /** Bind address. Default 127.0.0.1 (localhost only). */
  host?: string;
  /** Legacy single-admin secret (or DASHBOARD_TOKEN env). */
  token?: string;
  /** Up to 2 users: `username:role:scrypt$salt$hash,...` (or DASHBOARD_USERS env). */
  users?: string;
  /** Override session TTL in ms (mostly for tests). */
  sessionTtlMs?: number;
}

const LOCAL_ORIGIN_RE = /^https?:\/\/(localhost|127\.0\.0\.1|\[::1\])(:\d+)?$/i;
const MAX_LOGIN_BODY_BYTES = 4 * 1024;
const MAX_WS_PAYLOAD_BYTES = 16 * 1024;
const MAX_WS_CONNECTIONS = 4;

interface AuthedWebSocket extends WebSocket {
  dashboardUser?: {
    username: string;
    role: DashboardRole;
  };
}

function applySecurityHeaders(res: http.ServerResponse, isApi: boolean): void {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
  );
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), payment=()');
  if (isApi) {
    res.setHeader('Cache-Control', 'no-store');
  }
}

function sendJson(res: http.ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(body));
}

function isSecureRequest(req: http.IncomingMessage): boolean {
  const proto = req.headers['x-forwarded-proto'];
  if (typeof proto === 'string' && proto.split(',')[0].trim().toLowerCase() === 'https') {
    return true;
  }
  return Boolean((req.socket as { encrypted?: boolean })?.encrypted);
}

function getRateLimitKey(req: http.IncomingMessage): string {
  const remote = req.socket?.remoteAddress || 'local';
  const ua = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'].slice(0, 64) : '';
  return `${remote}|${ua}`;
}

function readJsonBody(req: http.IncomingMessage, maxBytes: number): Promise<Record<string, unknown>> {
  return new Promise((resolve, reject) => {
    let total = 0;
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => {
      total += chunk.length;
      if (total > maxBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        const raw = Buffer.concat(chunks).toString('utf-8').trim();
        if (!raw) {
          resolve({});
          return;
        }
        const parsed = JSON.parse(raw);
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          reject(new Error('INVALID_JSON'));
          return;
        }
        resolve(parsed as Record<string, unknown>);
      } catch {
        reject(new Error('INVALID_JSON'));
      }
    });
    req.on('error', () => reject(new Error('READ_ERROR')));
  });
}

function broadcast(message: WebSocketMessage): void {
  if (!wss) return;
  const data = JSON.stringify(message);
  wss.clients.forEach((client) => {
    if (client.readyState === WebSocket.OPEN) {
      client.send(data);
    }
  });
}

export function startDashboard(options: number | DashboardOptions = 3001): http.Server {
  const port = typeof options === 'number' ? options : (options.port ?? 3001);
  const host = (typeof options === 'object' && options.host) || process.env.DASHBOARD_HOST || '127.0.0.1';
  const usersConfig = typeof options === 'object' && options.users !== undefined ? options.users : process.env.DASHBOARD_USERS;
  const legacyToken = typeof options === 'object' && options.token !== undefined ? options.token : process.env.DASHBOARD_TOKEN;
  const sessionTtlMs = typeof options === 'object' ? options.sessionTtlMs : undefined;

  const auth = new DashboardAuthManager({
    users: usersConfig,
    legacyToken,
    sessionTtlMs,
  });

  const distPath = path.resolve(__dirname, '../../dashboard/dist');
  const distPrefix = distPath.endsWith(path.sep) ? distPath : distPath + path.sep;

  server = http.createServer(async (req, res) => {
    const url = new URL(req.url || '/', `http://localhost:${port}`);
    const isApi = url.pathname.split('/')[1] === 'api';

    applySecurityHeaders(res, isApi);

    // CORS: reflect localhost origins only; remote origins get no CORS header.
    const origin = req.headers.origin;
    if (origin && LOCAL_ORIGIN_RE.test(origin)) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
      res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    }

    if (req.method === 'OPTIONS') {
      res.writeHead(204);
      res.end();
      return;
    }

    // Auth introspection & session endpoints (accessible before login)
    if (url.pathname === '/api/auth/me' && req.method === 'GET') {
      if (!auth.isEnabled()) {
        sendJson(res, 200, { authEnabled: false, authenticated: true });
        return;
      }
      const sessionId = auth.parseCookieHeader(req.headers.cookie);
      const session = auth.getSession(sessionId);
      if (!session) {
        sendJson(res, 200, { authEnabled: true, authenticated: false });
        return;
      }
      sendJson(res, 200, {
        authEnabled: true,
        authenticated: true,
        user: { username: session.username, role: session.role },
      });
      return;
    }

    if (url.pathname === '/api/auth/login' && req.method === 'POST') {
      if (!auth.isEnabled()) {
        sendJson(res, 200, { ok: true, authEnabled: false });
        return;
      }

      const rateKey = getRateLimitKey(req);
      const rate = auth.checkRateLimit(rateKey);
      if (!rate.allowed) {
        res.setHeader('Retry-After', String(rate.retryAfterSec ?? 60));
        sendJson(res, 429, { error: 'Too many failed login attempts. Try again later.' });
        return;
      }

      let body: Record<string, unknown>;
      try {
        body = await readJsonBody(req, MAX_LOGIN_BODY_BYTES);
      } catch (err) {
        const msg = (err as Error).message;
        sendJson(res, msg === 'PAYLOAD_TOO_LARGE' ? 413 : 400, { error: 'Invalid login payload' });
        return;
      }

      const username = typeof body.username === 'string' ? body.username : '';
      const secret =
        typeof body.secret === 'string'
          ? body.secret
          : typeof body.token === 'string'
            ? body.token
            : '';

      const user = auth.authenticate(username, secret);
      if (!user) {
        auth.recordLoginFailure(rateKey);
        console.warn(`[Dashboard][AUDIT] Failed login attempt for user "${username || '(blank)'}"`);
        sendJson(res, 401, { error: 'Invalid credentials' });
        return;
      }

      auth.clearLoginFailures(rateKey);
      const session = auth.createSession(user);
      res.setHeader('Set-Cookie', auth.buildSessionCookie(session.id, isSecureRequest(req)));
      console.log(`[Dashboard][AUDIT] User "${user.username}" (${user.role}) logged in`);
      sendJson(res, 200, {
        ok: true,
        user: { username: user.username, role: user.role },
      });
      return;
    }

    if (url.pathname === '/api/auth/logout' && req.method === 'POST') {
      const sessionId = auth.parseCookieHeader(req.headers.cookie);
      const session = auth.getSession(sessionId);
      if (session) {
        console.log(`[Dashboard][AUDIT] User "${session.username}" logged out`);
      }
      auth.revokeSession(sessionId);
      res.setHeader('Set-Cookie', auth.buildClearCookie(isSecureRequest(req)));
      sendJson(res, 200, { ok: true });
      return;
    }

    // All remaining /api/* routes require a valid HttpOnly session cookie when auth is enabled.
    // Query-string tokens (?token=...) are deliberately NOT accepted.
    if (auth.isEnabled() && isApi) {
      const sessionId = auth.parseCookieHeader(req.headers.cookie);
      const session = auth.getSession(sessionId);
      if (!session) {
        sendJson(res, 401, { error: 'Authentication required' });
        return;
      }
    }

    if (url.pathname === '/api/status') {
      sendJson(res, 200, dashboardEmitter.getFullData());
      return;
    }

    if (url.pathname === '/api/state') {
      sendJson(res, 200, dashboardEmitter.getState());
      return;
    }

    if (url.pathname === '/api/config') {
      sendJson(res, 200, dashboardEmitter.getConfig());
      return;
    }

    if (url.pathname === '/api/logs') {
      sendJson(res, 200, dashboardEmitter.getLogs());
      return;
    }

    if (url.pathname === '/api/history') {
      sendJson(res, 200, loadHistory());
      return;
    }

    if (url.pathname.startsWith('/api/history/')) {
      const sessionId = decodeURIComponent(url.pathname.slice('/api/history/'.length));
      const session = getSession(sessionId);
      if (session) {
        sendJson(res, 200, session);
      } else {
        sendJson(res, 404, { error: 'Session not found' });
      }
      return;
    }

    if (url.pathname === '/health') {
      sendJson(res, 200, { status: 'ok', uptime: process.uptime() });
      return;
    }

    if (isApi) {
      sendJson(res, 404, { error: 'Not found' });
      return;
    }

    // Serve static files from dashboard/dist with explicit path-traversal defense
    let decodedPath: string;
    try {
      decodedPath = decodeURIComponent(url.pathname);
    } catch {
      sendJson(res, 400, { error: 'Bad request' });
      return;
    }

    if (decodedPath.includes('\0') || decodedPath.includes('..') || decodedPath.includes('/.')) {
      sendJson(res, 403, { error: 'Forbidden' });
      return;
    }

    const relPath = decodedPath === '/' ? 'index.html' : decodedPath.replace(/^\/+/, '');
    const resolvedPath = path.resolve(distPath, relPath);

    if (resolvedPath !== distPath && !resolvedPath.startsWith(distPrefix)) {
      sendJson(res, 403, { error: 'Forbidden' });
      return;
    }

    if (fs.existsSync(resolvedPath) && fs.statSync(resolvedPath).isFile()) {
      const ext = path.extname(resolvedPath);
      const mimeTypes: Record<string, string> = {
        '.html': 'text/html; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.json': 'application/json; charset=utf-8',
        '.png': 'image/png',
        '.svg': 'image/svg+xml',
        '.ico': 'image/x-icon',
      };
      const contentType = mimeTypes[ext] || 'application/octet-stream';

      res.writeHead(200, { 'Content-Type': contentType });
      fs.createReadStream(resolvedPath).pipe(res);
      return;
    }

    // SPA fallback - serve index.html for client-side routes
    const indexPath = path.join(distPath, 'index.html');
    if (fs.existsSync(indexPath)) {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      fs.createReadStream(indexPath).pipe(res);
      return;
    }

    sendJson(res, 404, { error: 'Not found' });
  });

  wss = new WebSocketServer({ noServer: true, maxPayload: MAX_WS_PAYLOAD_BYTES });

  server.on('upgrade', (req, socket, head) => {
    const origin = req.headers.origin;
    if (origin && !LOCAL_ORIGIN_RE.test(origin)) {
      socket.write('HTTP/1.1 403 Forbidden\r\n\r\n');
      socket.destroy();
      return;
    }

    if (wss && wss.clients.size >= MAX_WS_CONNECTIONS) {
      socket.write('HTTP/1.1 429 Too Many Requests\r\n\r\n');
      socket.destroy();
      return;
    }

    let wsUser: { username: string; role: DashboardRole } = { username: 'local', role: 'admin' };
    if (auth.isEnabled()) {
      const sessionId = auth.parseCookieHeader(req.headers.cookie);
      const session = auth.getSession(sessionId);
      if (!session) {
        socket.write('HTTP/1.1 401 Unauthorized\r\n\r\n');
        socket.destroy();
        return;
      }
      wsUser = { username: session.username, role: session.role };
    }

    wss!.handleUpgrade(req, socket, head, (ws) => {
      (ws as AuthedWebSocket).dashboardUser = wsUser;
      wss!.emit('connection', ws, req);
    });
  });

  wss.on('connection', (ws: AuthedWebSocket) => {
    const actor = ws.dashboardUser ?? { username: 'local', role: 'admin' as DashboardRole };
    console.log(`[Dashboard] Client connected (${actor.username}, role=${actor.role})`);

    // Send full state on connect
    ws.send(JSON.stringify({
      type: 'full',
      payload: dashboardEmitter.getFullData(),
    } as WebSocketMessage));

    // Handle incoming commands with schema & RBAC checks
    ws.on('message', (data) => {
      try {
        const message = JSON.parse(data.toString());
        if (!message || typeof message !== 'object' || Array.isArray(message)) {
          return;
        }
        if (message.type !== 'command') {
          return;
        }
        if (typeof message.command !== 'string' || message.command.length === 0 || message.command.length > 64) {
          return;
        }
        if (
          message.payload !== undefined &&
          (typeof message.payload !== 'object' || message.payload === null || Array.isArray(message.payload))
        ) {
          return;
        }

        if (auth.isEnabled() && actor.role !== 'admin') {
          console.warn(`[Dashboard][AUDIT] Blocked command "${message.command}" from readonly user "${actor.username}"`);
          ws.send(JSON.stringify({
            type: 'error',
            payload: `Permission denied: "${actor.username}" has readonly access`,
          } as WebSocketMessage));
          return;
        }

        console.log(`[Dashboard][AUDIT] Command "${message.command}" from "${actor.username}"`);
        dashboardEmitter.emit('command', {
          command: message.command,
          payload: message.payload ?? {},
          actor: actor.username,
        });
      } catch (e) {
        console.error('[Dashboard] Failed to parse message:', e);
      }
    });

    ws.on('close', () => {
      console.log(`[Dashboard] Client disconnected (${actor.username})`);
    });

    ws.on('error', (err) => {
      console.error('[Dashboard] WebSocket error:', err.message);
    });
  });

  // Subscribe to state changes (remove prior listeners if restarted)
  if (stateListener) dashboardEmitter.off('state', stateListener);
  if (logListener) dashboardEmitter.off('log', logListener);
  if (configListener) dashboardEmitter.off('config', configListener);

  stateListener = (state) => broadcast({ type: 'state', payload: state });
  logListener = (entry) => broadcast({ type: 'log', payload: entry });
  configListener = (config) => broadcast({ type: 'config', payload: config });

  dashboardEmitter.on('state', stateListener);
  dashboardEmitter.on('log', logListener);
  dashboardEmitter.on('config', configListener);

  server.listen(port, host, () => {
    const shownUrl = `http://${host === '0.0.0.0' ? 'localhost' : host}:${port}`;
    const authMode = auth.isEnabled()
      ? `${auth.userCount()}-user cookie auth`
      : 'no auth (local dry-run)';
    console.log(`[Dashboard] Server running at ${shownUrl} (${authMode})`);
    if (host === '0.0.0.0') {
      console.log('[Dashboard] ⚠️  Bound to ALL interfaces — anyone on your network can reach this dashboard.');
    }
  });

  return server;
}

export function stopDashboard(): Promise<void> {
  return new Promise((resolve) => {
    if (stateListener) {
      dashboardEmitter.off('state', stateListener);
      stateListener = null;
    }
    if (logListener) {
      dashboardEmitter.off('log', logListener);
      logListener = null;
    }
    if (configListener) {
      dashboardEmitter.off('config', configListener);
      configListener = null;
    }
    if (wss) {
      for (const client of wss.clients) {
        client.terminate();
      }
      wss.close();
      wss = null;
    }
    if (server) {
      server.close(() => {
        server = null;
        resolve();
      });
    } else {
      resolve();
    }
  });
}

export { dashboardEmitter };
