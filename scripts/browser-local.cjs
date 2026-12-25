// Optional real-browser smoke check. Uses installed tooling/Chrome; never downloads it.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const root = path.resolve(__dirname, '..');
const runtime = path.join(root, '.work/localhost');
const { chromium } = require(process.env.PLAYWRIGHT_MODULE || 'playwright');
const report = { status: 'running', checks: [], layouts: [], page_errors: [], console_errors: [], api_errors: [], generation: 'disabled', data_policy: 'New browser verification account and hypothetical inventory retained.' };
const output = path.join(root, 'docs/localhost/browser-verification.json');

async function main() {
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_EXECUTABLE || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
    headless: true,
    args: ['--disable-background-networking', '--disable-component-update', '--no-first-run'],
  });
  try {
    const context = await browser.newContext({ viewport: { width: 1440, height: 1000 }, acceptDownloads: true });
    await context.route('**/*', route => {
      const url = new URL(route.request().url());
      return ['127.0.0.1', 'localhost'].includes(url.hostname) || ['data:', 'blob:'].includes(url.protocol) ? route.continue() : route.abort();
    });
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    page.on('pageerror', error => report.page_errors.push(error.message));
    page.on('console', msg => { if (msg.type() === 'error') report.console_errors.push(msg.text()); });
    page.on('response', response => {
      if (response.status() >= 400 && response.url().includes('/api/')) report.api_errors.push({ path: new URL(response.url()).pathname, status: response.status() });
    });
    const username = 'browser_check_' + crypto.randomBytes(5).toString('hex');
    const password = crypto.randomBytes(24).toString('base64url');
    await page.goto('http://127.0.0.1:5173/');
    await page.getByRole('heading', { name: 'Welcome back' }).waitFor();
    await page.getByRole('button', { name: 'Create an account', exact: true }).click();
    await page.getByLabel('Username', { exact: true }).fill(username);
    await page.getByLabel('Password', { exact: true }).fill(password);
    await page.getByLabel('Confirm password', { exact: true }).fill(password);
    await page.getByRole('button', { name: 'Register', exact: true }).click();
    await page.getByRole('heading', { name: 'Overview', level: 1 }).waitFor();
    report.checks.push('browser registration');
    await page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await page.getByRole('heading', { name: 'Welcome back' }).waitFor();
    await page.getByLabel('Username', { exact: true }).fill(username);
    await page.getByLabel('Password', { exact: true }).fill(password);
    await page.getByRole('button', { name: 'Sign in', exact: true }).click();
    await page.getByRole('heading', { name: 'Overview', level: 1 }).waitFor();
    report.checks.push('browser logout and login');

    async function navigate(name) {
      const menu = page.getByRole('button', { name: 'Open navigation', exact: true });
      if (await menu.isVisible()) await menu.click();
      await page.getByRole('navigation', { name: 'Main navigation' }).getByRole('button', { name, exact: true }).click();
      await page.getByRole('heading', { name, level: 1 }).waitFor();
    }
    await navigate('Vulnerability Explorer');
    await page.getByLabel('Search CVE ID or description', { exact: true }).fill('SQL injection');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await page.locator('table tbody tr').first().waitFor();
    report.checks.push('browser keyword results');
    await page.getByRole('button', { name: 'Semantic Search', exact: true }).click();
    // Explicit label avoids relying on backend test fixtures or injecting UI state.
    const semanticBox = page.locator('#semantic-query');
    if (await semanticBox.count()) await semanticBox.fill('SQL injection vulnerabilities');
    else await page.locator('.search-form input').fill('SQL injection vulnerabilities');
    await page.getByRole('button', { name: 'Search', exact: true }).click();
    await page.locator('table tbody tr').first().waitFor({ timeout: 60000 });
    report.checks.push('browser semantic results');
    await navigate('Multi-Agent Analysis');
    await page.getByLabel('Analysis request').fill('SQL injection vulnerabilities');
    await page.getByRole('button', { name: 'Analyze evidence', exact: true }).click();
    await page.getByText('Workflow: completed', { exact: true }).waitFor();
    await page.getByLabel('Retrieval evidence selection').waitFor();
    report.checks.push('browser hybrid and deterministic agents');

    await navigate('Software Monitoring');
    const examplePath = path.join(runtime, 'inventory-example.json');
    if (!fs.existsSync(examplePath)) throw new Error('Prepare the source-derived hypothetical inventory example before browser verification.');
    const inventory = JSON.parse(fs.readFileSync(examplePath, 'utf8'));
    for (const [key, value] of Object.entries(inventory)) {
      if (value !== null) await page.getByLabel(key.replaceAll('_', ' '), { exact: true }).fill(String(value));
    }
    await page.getByRole('button', { name: 'Add software', exact: true }).click();
    await page.getByText(inventory.name, { exact: true }).first().waitFor();
    report.checks.push('browser inventory form and retained record');
    await navigate('Reports');
    await page.getByRole('heading', { name: 'Security Reports', exact: true }).waitFor();
    for (const format of ['PDF', 'CSV']) {
      const downloadPromise = page.waitForEvent('download');
      await page.getByRole('button', { name: `Download ${format}`, exact: true }).click();
      const download = await downloadPromise;
      const target = path.join(runtime, `browser-report.${format.toLowerCase()}`);
      await download.saveAs(target);
      if (format === 'PDF' && !fs.readFileSync(target).subarray(0, 5).equals(Buffer.from('%PDF-'))) throw new Error('Invalid downloaded PDF');
      report.checks.push(`browser ${format} download`);
    }
    const axe = path.join(root, 'frontend/node_modules/axe-core/axe.min.js');
    const pages = ['Overview', 'Vulnerability Explorer', 'AI Assistant', 'Multi-Agent Analysis', 'Software Monitoring', 'Reports', 'Settings'];
    for (const width of [1440, 1024, 768, 390]) {
      await page.setViewportSize({ width, height: 1000 });
      for (const name of pages) {
        await navigate(name);
        await page.waitForFunction(() => ![...document.querySelectorAll('[role="status"]')].some(el => /Loading|Checking backend/.test(el.textContent)), undefined, { timeout: 15000 });
        const overflow = await page.evaluate(() => ({ width: innerWidth, content: document.documentElement.scrollWidth }));
        await page.addScriptTag({ path: axe });
        const violations = await page.evaluate(async () => (await axe.run(document, { runOnly: { type: 'tag', values: ['wcag2a', 'wcag2aa', 'wcag21aa'] } })).violations.map(v => ({ id: v.id, impact: v.impact, nodes: v.nodes.length })));
        report.layouts.push({ width, page: name, horizontal_overflow: overflow.content > overflow.width + 1, accessibility_violations: violations });
        if (name === 'Overview') await page.screenshot({ path: path.join(runtime, `overview-${width}.png`), fullPage: true });
      }
    }
    await page.setViewportSize({ width: 1440, height: 1000 });
    await page.getByRole('button', { name: 'Sign out', exact: true }).click();
    await page.getByRole('heading', { name: 'Welcome back' }).waitFor();
    report.checks.push('browser final logout');
    report.status = report.page_errors.length === 0 && report.api_errors.length === 0 && report.layouts.every(item => !item.horizontal_overflow && !item.accessibility_violations.some(v => ['critical', 'serious'].includes(v.impact))) ? 'passed' : 'issues_found';
  } catch (error) {
    report.status = 'failed';
    report.failure = error.message;
    throw error;
  } finally {
    fs.writeFileSync(output, JSON.stringify(report, null, 2));
    await browser.close();
  }
  console.log(JSON.stringify(report, null, 2));
}
main().catch(error => { console.error(`Browser verification failed: ${error.message}`); process.exitCode = 1; });
