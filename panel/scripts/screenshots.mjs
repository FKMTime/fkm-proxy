// Screenshots of the production build (served with the strict CSP and the mock API) in light and
// dark mode. Fails if the browser reports any CSP violation or console error.
// Run `pnpm build` first. Browser: Playwright's chromium (`pnpm exec playwright install chromium`)
// or set CHROMIUM_PATH.
import { mkdir } from 'node:fs/promises';
import { chromium } from 'playwright';
import { serve } from './serve.mjs';

const port = 4174;
const server = await serve(port);
const base = `http://127.0.0.1:${port}`;
const out = new URL('../screenshots/', import.meta.url).pathname;
await mkdir(out, { recursive: true });

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM_PATH || undefined });
const problems = [];

const pages = [
	['overview', '/', 'text=Top tunnels'],
	['tunnels', '/tunnels', 'text=wls.fkmtime.com'],
	['tunnel-detail', '/tunnels/wls', 'text=185.247.137.171:48731'],
	['api-keys', '/api-keys', 'text=grafana-scraper']
];

try {
	for (const scheme of ['light', 'dark']) {
		const ctx = await browser.newContext({
			colorScheme: scheme,
			viewport: { width: 1440, height: 900 },
			deviceScaleFactor: 1
		});
		const page = await ctx.newPage();
		page.on('console', (m) => {
			if (m.type() === 'error' || /Content.Security.Policy/i.test(m.text()))
				problems.push(`[${scheme}] console ${m.type()}: ${m.text()}`);
		});
		page.on('pageerror', (e) => problems.push(`[${scheme}] page error: ${e.message}`));
		await page.addInitScript(() => {
			document.addEventListener('securitypolicyviolation', (e) =>
				console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`)
			);
		});
		for (const [name, path, ready] of pages) {
			await page.goto(base + path);
			await page.waitForSelector(ready, { timeout: 10_000 });
			await page.waitForTimeout(400); // charts settle
			const file = `${out}${name}-${scheme}.png`;
			await page.screenshot({ path: file, fullPage: true });
			console.log(file);
		}
		await ctx.close();
	}
	await smoke();
} finally {
	await browser.close();
	server.close();
}

// Exercise the main flows against the mock API under the CSP.
async function smoke() {
	const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
	const page = await ctx.newPage();
	page.on('pageerror', (e) => problems.push(`[smoke] page error: ${e.message}`));
	const step = async (label, fn) => {
		try {
			await fn();
			console.log(`ok   ${label}`);
		} catch (e) {
			problems.push(`[smoke] ${label}: ${e.message.split('\n')[0]}`);
		}
	};

	await page.goto(base + '/tunnels');
	await step('create tunnel shows token and client command', async () => {
		await page.getByRole('button', { name: 'New tunnel' }).first().click();
		await page.getByLabel('Name').fill('Bad_Name');
		await page.getByText('Lowercase only.').waitFor();
		await page.getByLabel('Name').fill('smoke-test');
		await page.getByRole('button', { name: 'Create tunnel' }).click();
		await page.getByText('fkm-proxy-client --token').waitFor();
		await page.getByText(':6969 -a 127.0.0.1:80').waitFor();
		await page.screenshot({ path: `${out}tunnel-created-light.png` });
		await page.getByRole('button', { name: 'Done' }).click();
		await page.getByRole('link', { name: 'smoke-test', exact: true }).waitFor();
	});
	await step('reveal token on detail page', async () => {
		await page.goto(base + '/tunnels/smoke-test');
		await page.getByRole('button', { name: 'Reveal token' }).click();
		await page.getByText('fkm-proxy-client --token').waitFor();
	});
	await step('range choice persists across reloads', async () => {
		await page.getByRole('button', { name: '7d' }).click();
		await page.getByText('Bytes in · 7d').waitFor();
		await page.reload();
		await page.getByText('Bytes in · 7d').waitFor();
	});
	await step('delete requires typing the name', async () => {
		await page.getByRole('button', { name: 'Delete' }).click();
		const confirm = page.getByRole('dialog').getByRole('button', { name: 'Delete' });
		if (await confirm.isEnabled()) throw new Error('delete enabled before typing the name');
		await page.getByRole('dialog').getByLabel('Tunnel name').fill('smoke-test');
		await confirm.click();
		await page.waitForURL(base + '/tunnels');
	});
	await step('401 shows the session-expired state', async () => {
		await page.route('**/api/v1/tunnels', (r) =>
			r.fulfill({
				status: 401,
				contentType: 'application/json',
				body: '{"error":{"code":"unauthorized","message":"Unauthorized"}}'
			})
		);
		await page.goto(base + '/tunnels');
		await page.getByText('Session expired').waitFor();
		await page.getByRole('button', { name: 'Reload' }).waitFor();
	});
	await ctx.close();
}

if (problems.length) {
	console.error(problems.join('\n'));
	process.exit(1);
}
console.log('no CSP violations or console errors');
