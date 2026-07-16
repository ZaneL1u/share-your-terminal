// Explicit contributor installation. No system trust is changed.
// SYT_TEST_BROWSER=chromium (default) installs the Playwright Chromium build
// matching the lock; SYT_TEST_BROWSER=firefox installs Firefox and needs NSS.
import { spawnSync } from 'node:child_process';
export function selectedBrowser() {
  const name = process.env.SYT_TEST_BROWSER || 'chromium';
  if (!['chromium', 'firefox'].includes(name)) throw new Error('SYT_TEST_BROWSER must be chromium or firefox');
  return name;
}
export function certutilPath() {
  for (const executable of [process.env.SYT_TEST_CERTUTIL, '/opt/homebrew/opt/nss/bin/certutil', '/usr/local/opt/nss/bin/certutil', 'certutil'].filter(Boolean)) {
    const probe = spawnSync(executable, ['-H'], { encoding: 'utf8', timeout: 10000 });
    if (!probe.error && /certificate|database/i.test((probe.stdout || '') + (probe.stderr || ''))) return executable;
  }
  throw new Error('NSS certutil required: macOS brew install nss; Ubuntu apt-get install libnss3-tools. Windows certutil.exe is not NSS. Set SYT_TEST_CERTUTIL explicitly if needed.');
}
if (process.argv[1]?.endsWith('install-browser.mjs')) {
  const name = selectedBrowser();
  if (name === 'firefox') certutilPath();
  const cli = new URL('../../../node_modules/playwright/cli.js', import.meta.url);
  const installed = spawnSync(process.execPath, [cli.pathname, 'install', name], { stdio: 'inherit', timeout: 300000 });
  if (installed.error || installed.status !== 0) process.exit(1);
}
