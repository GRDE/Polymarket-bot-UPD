/**
 * Dashboard Module Exports
 */

export { startDashboard, stopDashboard, dashboardEmitter } from './server.js';
export type { DashboardOptions } from './server.js';
export { DashboardEmitter } from './state-emitter.js';
export {
  DashboardAuthManager,
  parseDashboardUsers,
  hashSecret,
  verifySecret,
  MAX_DASHBOARD_USERS,
  SESSION_COOKIE_NAME,
} from './auth.js';
export type { DashboardRole, DashboardUserRecord, DashboardSession } from './auth.js';
export type {
  BotState,
  BotConfig,
  LogEntry,
  LogLevel,
  DashboardData,
  WebSocketMessage,
  DashboardAuthInfo,
} from './types.js';
