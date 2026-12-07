import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { createInterface } from 'node:readline';
import { chromium } from 'playwright';

const root = new URL('../../', import.meta.url);
const fixture = spawn(process.env.PYTHON || 'python3', ['python/tests/browser_fixture.py'], {
  cwd: root, env: { ...process.env, PYTHONPATH: 'python' }, stdio: ['pipe', 'pipe', 'inherit'],
});
const lines = createInterface({ input: fixture.stdout });
let browser;
try {
  const [config] = await Promise.race([
    once(lines, 'line', { signal: AbortSignal.timeout(15000) }),
    once(fixture, 'exit').then(([code]) => { throw new Error(`Gateway fixture exited with ${code}`); }),
  ]);
  const { url, token } = JSON.parse(config);
  browser = await chromium.launch({ executablePath: process.env.CHROME_BIN || undefined, args: ['--disable-dev-shm-usage'] });
  const page = await browser.newPage({ viewport: { width: 1280, height: 900 } });
  page.setDefaultTimeout(7500);
  const errors = [];
  page.on('pageerror', (error) => errors.push(error.message));
  await page.goto(url);
  await page.getByLabel('Access token').fill('bad.token');
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByText('The access token was rejected.').waitFor();
  await page.getByLabel('Access token').fill(token);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByText('facility connected').waitFor();
  await page.getByRole('heading', { name: 'Device fleet' }).waitFor();
  assert.equal(await page.locator('#device-count').textContent(), '2');
  await page.getByLabel('Filter devices').fill('Cooling');
  assert.equal(await page.getByRole('row').count(), 2);
  await page.getByRole('button', { name: 'Cooling Pump' }).click();
  await page.getByText('4 readings').waitFor();
  assert.equal(await page.locator(':focus').textContent(), 'Cooling Pump');
  await page.getByRole('button', { name: 'Vibration' }).click();
  await page.getByRole('img', { name: /Vibration history, 4 readings/ }).waitFor();
  await page.getByText('0.4 mm/s', { exact: true }).first().waitFor();
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Export CSV' }).click()]);
  assert.equal(download.suggestedFilename(), 'pump-telemetry.csv');
  const csv = await readFile(await download.path(), 'utf8');
  assert.match(csv, /id,device,received_ms,sequence/);
  assert.match(csv, /,pump,/);
  assert.doesNotMatch(csv, /,motor,/);
  await page.setViewportSize({ width: 390, height: 844 });
  assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByRole('heading', { name: 'Connect to the gateway' }).waitFor();
  await page.getByLabel('Access token').fill(token);
  await page.getByRole('button', { name: 'Connect' }).click();
  await page.getByRole('heading', { name: 'Device fleet' }).waitFor();
  assert.equal(await page.getByLabel('Filter devices').inputValue(), '');
  assert.deepEqual(errors, []);
  console.log('Passed dashboard login, filtering, charts, CSV, mobile layout, and sign-out.');
} finally {
  await browser?.close();
  lines.close();
  if (fixture.exitCode === null) {
    fixture.stdin.end('\n');
    await once(fixture, 'exit', { signal: AbortSignal.timeout(5000) });
  }
}
