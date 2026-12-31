// Render only the local synthetic demo. The throwaway session stays in memory.
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { existsSync } from 'node:fs';

const out = process.argv[2];
const bin = process.env.PATH.split(':').find(dir =>
  dir.endsWith('node_modules/.bin') && existsSync(join(dir, '../playwright/package.json')));
const { chromium } = createRequire(join(bin, '../noop.js'))('playwright');
const port = String(40000 + process.pid % 20000);
const base = 'http://127.0.0.1:' + port;
const demo = spawn('cargo', ['test', '--locked', '--test', 'screenshots', '--', '--ignored', '--nocapture'], {
  env: { ...process.env, KEYRING_DEMO_PORT: port }, detached: true, stdio: ['ignore', 'pipe', 'inherit'],
});
let browser;
function stop() {
  if (demo.exitCode === null && demo.signalCode === null) process.kill(-demo.pid, 'SIGTERM');
}
process.once('exit', stop);
process.once('SIGINT', () => process.exit(130));
process.once('SIGTERM', () => process.exit(143));
try {
  const lines = createInterface({ input: demo.stdout });
  let session;
  for await (const line of lines) {
    if (line.startsWith('KEYRING_DEMO_COOKIE=')) {
      session = line.slice('KEYRING_DEMO_COOKIE='.length);
      break;
    }
  }
  if (!session) throw new Error('Demo stopped before sign-in');
  browser = await chromium.launch();
  const context = await browser.newContext({
    viewport: { width: 1280, height: 1000 }, deviceScaleFactor: 3, colorScheme: 'light',
    locale: 'en-AU', timezoneId: 'UTC', reducedMotion: 'reduce',
  });
  const [name, value] = session.split('=');
  await context.addCookies([{ name, value, url: base }]);
  const page = await context.newPage();
  async function shot(file, path) {
    if (path && (await page.goto(base + path)).status() !== 200) throw new Error(path);
    await page.evaluate(() => document.fonts.ready);
    await page.screenshot({ path: join(out, file + '.png'), animations: 'disabled', caret: 'hide' });
  }
  await shot('home', '/');
  await shot('query0', '/search');
  const query = 'payments';
  for (let i = 1; i <= query.length; i++) {
    await page.locator('#q').fill(query.slice(0, i));
    await shot('query' + i);
  }
  await page.locator('form.filters button[type=submit]').click();
  await page.getByText('apple-pay-merchant-key', { exact: true }).first().waitFor();
  await shot('search');
  await shot('compare', '/environments?group=payments');
  await shot('set', '/environments/set?vaults=kv-payments-dev,kv-payments-test,kv-payments-prod&name=apple-pay-merchant-key');
  await shot('expiry', '/expiry');
  await shot('audit', '/v/kv-payments-prod/audit');
  const change = page.locator('table.ledger tbody tr').filter({ hasText: 'Set secret value' });
  await change.locator('td:nth-child(2) summary').click();
  await shot('actor');
} finally {
  stop();
  await browser?.close();
}
