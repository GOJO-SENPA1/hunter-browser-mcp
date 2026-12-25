#!/usr/bin/env node
// Ensure a Chromium build is available, then start the MCP server.
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { existsSync } from 'node:fs';

const require = createRequire(import.meta.url);
const { chromium } = await import('playwright');
const exe = chromium.executablePath();
if (!existsSync(exe)) {
  const pwDir = dirname(require.resolve('playwright/package.json'));
  const cli = join(pwDir, 'cli.js');
  process.stderr.write(`[hunter-browser] Chromium not found, installing: ${exe}\n`);
  // stdout is the MCP stdio channel: send installer output to stderr only.
  const r = spawnSync(process.execPath, [cli, 'install', 'chromium'], {
    stdio: ['ignore', 2, 2],
    env: process.env,
  });
  if (r.status !== 0) {
    process.stderr.write('[hunter-browser] failed to install Chromium\n');
    process.exit(r.status || 1);
  }
}
await import('./server.js');
