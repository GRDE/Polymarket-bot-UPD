#!/usr/bin/env npx tsx
/**
 * Generate a 256-bit secret and scrypt hash entry for DASHBOARD_USERS.
 *
 * Usage:
 *   npx tsx scripts/generate-dashboard-user.ts <username> [admin|readonly]
 *
 * Example (2-user setup):
 *   npx tsx scripts/generate-dashboard-user.ts owner admin
 *   npx tsx scripts/generate-dashboard-user.ts partner readonly
 */

import crypto from 'crypto';
import { hashSecret, type DashboardRole } from '../src/dashboard/auth.js';

function main() {
  const username = process.argv[2]?.trim();
  const roleArg = (process.argv[3]?.trim() || 'admin') as DashboardRole;

  if (!username || !/^[a-zA-Z0-9._-]{1,32}$/.test(username)) {
    console.error('Usage: npx tsx scripts/generate-dashboard-user.ts <username> [admin|readonly]');
    console.error('Username must match ^[a-zA-Z0-9._-]{1,32}$');
    process.exit(1);
  }

  if (roleArg !== 'admin' && roleArg !== 'readonly') {
    console.error(`Invalid role "${roleArg}". Must be "admin" or "readonly".`);
    process.exit(1);
  }

  const secret = crypto.randomBytes(32).toString('base64url');
  const hash = hashSecret(secret);
  const entry = `${username}:${roleArg}:${hash}`;

  console.log('\n=== Dashboard User Generated ===');
  console.log(`Username:   ${username}`);
  console.log(`Role:       ${roleArg}`);
  console.log(`Secret:     ${secret}   (share privately once — NOT stored in .env)`);
  console.log('\nAdd this entry to DASHBOARD_USERS in .env (comma-separated, max 2 users):');
  console.log(entry);
  console.log('');
}

main();
