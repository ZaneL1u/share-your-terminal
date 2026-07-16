// Runs the portable admin browser acceptance against the compiled syt-server.
// SYT_TEST_BROWSER selects the Playwright backend: chromium (default) or firefox.
import { spawnSync } from 'node:child_process';
import { mkdtempSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import { certutilPath, selectedBrowser } from './install-browser.mjs';
import { chromium, firefox } from 'playwright';
const name = selectedBrowser();
if (name === 'firefox') {
  certutilPath();
  if (!existsSync(firefox.executablePath())) throw new Error('Matching Firefox missing; run SYT_TEST_BROWSER=firefox npm run test:browser:install');
} else if (!existsSync(chromium.executablePath())) {
  throw new Error('Matching Chromium missing; run npm run test:browser:install');
}
const output = process.env.SA_VERIFY_OUTPUT_DIR || mkdtempSync(join(tmpdir(), 'syt-browser-wave-'));
const wave = process.env.SA_VERIFY_WAVE_ID || `local-${randomUUID()}`;
const child = spawnSync('go', ['test', '-json', '-p=1', '-count=1', '-timeout=8m', './tests/e2e/admin', '-run', '^TestP08PortableAdminBrowser$'], { env: {...process.env, SA_VERIFY_OUTPUT_DIR:resolve(output), SA_VERIFY_WAVE_ID:wave, SYT_P08_BROWSER_ACCEPTANCE:'1', SYT_TEST_BROWSER:name}, stdio:'inherit', timeout:510000 });
if (child.error || child.status !== 0) process.exit(1);
