// Serves the production build (build/) the way the Rust server will: SPA fallback and the strict
// CSP header, with the mock API from mock/ on /api/v1. Used by scripts/screenshots.mjs, or run
// directly (`node scripts/serve.mjs`) to try the built panel under the real CSP.
import { createServer } from 'node:http';
import { readFile, stat } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { mockApi } from '../mock/plugin.ts';

export const CSP = [
	"default-src 'self'",
	"script-src 'self'",
	"style-src 'self'",
	"img-src 'self' data:",
	"connect-src 'self'",
	"object-src 'none'",
	"base-uri 'none'",
	"form-action 'self'",
	"frame-ancestors 'none'"
].join('; ');

const TYPES = {
	'.html': 'text/html; charset=utf-8',
	'.js': 'text/javascript',
	'.css': 'text/css',
	'.svg': 'image/svg+xml',
	'.json': 'application/json'
};

export function serve(
	port = 4173,
	role = process.env.FKM_MOCK_ROLE === 'tunnels' ? 'tunnels' : 'admin'
) {
	const mock = mockApi({ role }).api.middleware;
	const root = new URL('../build/', import.meta.url).pathname;
	const server = createServer((req, res) => {
		mock(req, res, async () => {
			const path = normalize(decodeURIComponent(new URL(req.url ?? '/', 'http://x').pathname));
			let file = join(root, path);
			if (!file.startsWith(root)) file = join(root, 'index.html');
			try {
				if (!(await stat(file)).isFile()) throw new Error();
			} catch {
				file = join(root, 'index.html');
			}
			res.setHeader('Content-Security-Policy', CSP);
			res.setHeader('Content-Type', TYPES[extname(file)] ?? 'application/octet-stream');
			res.end(await readFile(file));
		});
	});
	return new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server)));
}

if (import.meta.url === `file://${process.argv[1]}`) {
	await serve(Number(process.env.PORT) || 4173);
	console.log(
		`build/ with mock API and strict CSP on http://127.0.0.1:${Number(process.env.PORT) || 4173}`
	);
}
