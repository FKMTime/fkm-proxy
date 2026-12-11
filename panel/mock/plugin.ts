// Fake implementation of docs/api.md for `pnpm dev:mock`. Runs inside the Vite dev server only.
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { Plugin } from 'vite';
import {
	ALL_SCOPES,
	createData,
	seriesFor,
	type MockApiKey,
	type Range,
	type Scope
} from './data.ts';

const NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const RANGES: Record<Range, { seconds: number; bucket: number }> = {
	'24h': { seconds: 86400, bucket: 300 },
	'7d': { seconds: 7 * 86400, bucket: 3600 },
	'30d': { seconds: 30 * 86400, bucket: 6 * 3600 }
};

class HttpError extends Error {
	status: number;
	code: string;
	constructor(status: number, code: string, message: string) {
		super(message);
		this.status = status;
		this.code = code;
	}
}

function randomToken() {
	let s = '';
	for (let i = 0; i < 38; i++) s += Math.floor(Math.random() * 10);
	return s.replace(/^0+/, '1');
}

function randomKey() {
	const a = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
	let s = 'fkm_';
	for (let i = 0; i < 43; i++) s += a[Math.floor(Math.random() * a.length)];
	return s;
}

async function readBody(req: IncomingMessage): Promise<Record<string, unknown>> {
	const chunks: Buffer[] = [];
	for await (const c of req) chunks.push(c as Buffer);
	if (!chunks.length) return {};
	try {
		return JSON.parse(Buffer.concat(chunks).toString('utf8'));
	} catch {
		throw new HttpError(400, 'bad_request', 'Invalid JSON body');
	}
}

/** Parses FKM_MOCK_SCOPES (comma list); unset means every scope, like an Access session. */
export function mockScopes(env: string | undefined): Scope[] {
	if (!env) return [...ALL_SCOPES];
	return env
		.split(',')
		.map((s) => s.trim())
		.filter((s): s is Scope => (ALL_SCOPES as readonly string[]).includes(s));
}

/** The scopes an endpoint needs (docs/api.md); none for /health, /me and /server. */
function scopesFor(method: string, seg: string[]): Scope[] {
	switch (seg[0]) {
		case 'stats':
			return ['stats:read'];
		case 'api-keys':
			return ['api_keys:manage'];
		case 'audit-log':
			return ['audit:read'];
		case 'tunnels':
			if (seg[2] === 'stats') return ['stats:read'];
			if (seg[2] === 'token' || seg[2] === 'rotate-token') return ['tunnels:tokens'];
			if (method === 'GET') return ['tunnels:read'];
			// Creating returns the new token.
			return seg.length === 1 ? ['tunnels:write', 'tunnels:tokens'] : ['tunnels:write'];
		default:
			return [];
	}
}

export function mockApi(opts: { scopes: Scope[] }): Plugin {
	const db = createData();
	const actor = 'dev@example.com';
	const ip = '127.0.0.1';
	let auditId = db.audit.length ? db.audit[0].id : 0;
	const audit = (action: string, target: string) =>
		db.audit.unshift({ id: ++auditId, at: new Date().toISOString(), actor, action, target, ip });

	const range = (u: URL): Range => {
		const r = u.searchParams.get('range') ?? '24h';
		if (!(r in RANGES)) throw new HttpError(400, 'bad_request', 'range must be 24h, 7d or 30d');
		return r as Range;
	};

	const stats = (r: Range, weight?: number, name?: string) => {
		const { seconds, bucket } = RANGES[r];
		const series = seriesFor(db, seconds, bucket, name, weight);
		const totals = series.reduce(
			(a, p) => ({
				bytes_in: a.bytes_in + p.bytes_in,
				bytes_out: a.bytes_out + p.bytes_out,
				requests: a.requests + p.requests
			}),
			{ bytes_in: 0, bytes_out: 0, requests: 0 }
		);
		return { range: r, bucket_seconds: bucket, series, totals };
	};

	const tunnel = (name: string) => {
		const t = db.tunnels.find((t) => t.name === name);
		if (!t) throw new HttpError(404, 'not_found', `Tunnel "${name}" not found`);
		return t;
	};
	/** Plausible fluctuating live throughput: a slow wave per tunnel plus jitter. */
	const liveRate = (t: (typeof db.tunnels)[number]) => {
		if (!t.online) return { bytes_in: 0, bytes_out: 0 };
		const phase = [...t.name].reduce((a, c) => a + c.charCodeAt(0), 0);
		const wave = 0.6 + 0.4 * Math.sin(Date.now() / 9000 + phase);
		const out = t.weight * 4e6 * wave * (0.8 + 0.4 * Math.random());
		return { bytes_in: Math.round(out * 0.13), bytes_out: Math.round(out) };
	};
	const pub = (t: (typeof db.tunnels)[number]) => {
		const { token: _token, weight: _weight, ...rest } = t;
		return { ...rest, rate: liveRate(t) };
	};
	const holds = (scopes: Scope[]) => scopes.every((s) => opts.scopes.includes(s));

	async function handle(req: IncomingMessage, url: URL): Promise<[number, unknown?]> {
		const method = req.method ?? 'GET';
		const path = url.pathname.replace(/^\/api\/v1/, '');
		const seg = path.split('/').filter(Boolean).map(decodeURIComponent);

		if (method !== 'GET' && req.headers['x-requested-with'] !== 'fkm-panel')
			throw new HttpError(403, 'forbidden', 'Missing X-Requested-With: fkm-panel');

		// Simulated latency so loading states are visible.
		await new Promise((r) => setTimeout(r, 150 + Math.random() * 200));

		if (method === 'GET' && path === '/health')
			return [200, { ok: true, version: db.server.version }];
		if (method === 'GET' && path === '/me')
			return [200, { auth: 'access', identity: actor, scopes: opts.scopes }];
		if (method === 'GET' && path === '/server') return [200, db.server];

		const needed = scopesFor(method, seg).find((s) => !opts.scopes.includes(s));
		if (needed) throw new HttpError(403, 'forbidden', `This action needs the ${needed} scope`);

		if (method === 'GET' && path === '/stats') {
			const r = range(url);
			const s = stats(r);
			const top = db.tunnels
				.map((t) => ({ name: t.name, ...stats(r, t.weight, t.name).totals }))
				.filter((t) => t.bytes_in + t.bytes_out > 0)
				.sort((a, b) => b.bytes_in + b.bytes_out - (a.bytes_in + a.bytes_out))
				.slice(0, 10);
			return [
				200,
				{
					...s,
					tunnels_total: db.tunnels.length,
					connectors_online: db.tunnels.filter((t) => t.online).length,
					rate: db.tunnels.map(liveRate).reduce(
						(a, r) => ({
							bytes_in: a.bytes_in + r.bytes_in,
							bytes_out: a.bytes_out + r.bytes_out
						}),
						{ bytes_in: 0, bytes_out: 0 }
					),
					top_tunnels: top
				}
			];
		}

		if (seg[0] === 'tunnels') {
			if (seg.length === 1 && method === 'GET') return [200, { tunnels: db.tunnels.map(pub) }];
			if (seg.length === 1 && method === 'POST') {
				const b = await readBody(req);
				const name = typeof b.name === 'string' ? b.name : '';
				if (!NAME_RE.test(name))
					throw new HttpError(400, 'invalid_name', `Invalid tunnel name "${name}"`);
				if (name === db.server.panel_domain.split('.')[0])
					throw new HttpError(400, 'reserved_name', `"${name}" is reserved`);
				if (db.tunnels.some((t) => t.name === name))
					throw new HttpError(409, 'tunnel_exists', `Tunnel "${name}" already exists`);
				const t = {
					name,
					domain: `${name}.${db.server.domain}`,
					description: typeof b.description === 'string' ? b.description : '',
					created_at: new Date().toISOString(),
					last_connected_at: null,
					online: false,
					connector: null,
					totals: { bytes_in: 0, bytes_out: 0, requests: 0 },
					token: randomToken(),
					weight: 0
				};
				db.tunnels.push(t);
				db.tunnels.sort((a, b) => a.name.localeCompare(b.name));
				audit('tunnel.create', name);
				return [201, { tunnel: pub(t), token: t.token }];
			}
			const t = tunnel(seg[1]);
			if (seg.length === 2) {
				if (method === 'GET') return [200, { tunnel: pub(t) }];
				if (method === 'PATCH') {
					const b = await readBody(req);
					if (typeof b.description !== 'string')
						throw new HttpError(400, 'bad_request', 'description must be a string');
					t.description = b.description;
					audit('tunnel.update', t.name);
					return [200, { tunnel: pub(t) }];
				}
				if (method === 'DELETE') {
					db.tunnels.splice(db.tunnels.indexOf(t), 1);
					audit('tunnel.delete', t.name);
					return [204];
				}
			}
			const disconnect = () => {
				if (t.online) t.last_connected_at = new Date().toISOString();
				t.online = false;
				t.connector = null;
			};
			if (seg[2] === 'token' && method === 'GET') return [200, { token: t.token }];
			if (seg[2] === 'rotate-token' && method === 'POST') {
				t.token = randomToken();
				disconnect();
				audit('tunnel.rotate_token', t.name);
				return [200, { token: t.token }];
			}
			if (seg[2] === 'disconnect' && method === 'POST') {
				disconnect();
				audit('tunnel.disconnect', t.name);
				return [204];
			}
			if (seg[2] === 'stats' && method === 'GET') return [200, stats(range(url), t.weight, t.name)];
		}

		if (seg[0] === 'api-keys') {
			if (seg.length === 1 && method === 'GET') return [200, { api_keys: db.apiKeys }];
			if (seg.length === 1 && method === 'POST') {
				const b = await readBody(req);
				if (typeof b.name !== 'string' || !b.name.trim())
					throw new HttpError(400, 'bad_request', 'name is required');
				const raw: unknown[] = Array.isArray(b.scopes) ? b.scopes : [];
				const scopes = ALL_SCOPES.filter((s) => raw.includes(s));
				if (raw.length === 0 || scopes.length !== new Set(raw).size)
					throw new HttpError(400, 'bad_request', 'scopes must be a non-empty list of scopes');
				if (!holds(scopes))
					throw new HttpError(403, 'forbidden', "A key can't be given scopes beyond your own");
				const key = randomKey();
				const k: MockApiKey = {
					id: crypto.randomUUID(),
					name: b.name.trim(),
					scopes,
					prefix: key.slice(0, 8),
					created_at: new Date().toISOString(),
					created_by: actor,
					last_used_at: null,
					expires_at: typeof b.expires_at === 'string' ? b.expires_at : null
				};
				db.apiKeys.push(k);
				audit('api_key.create', k.name);
				return [201, { api_key: k, key }];
			}
			if (seg.length === 2 && method === 'DELETE') {
				const i = db.apiKeys.findIndex((k) => k.id === seg[1]);
				if (i < 0) throw new HttpError(404, 'not_found', 'API key not found');
				if (!holds(db.apiKeys[i].scopes))
					throw new HttpError(403, 'forbidden', "Can't revoke a key with scopes beyond your own");
				audit('api_key.delete', db.apiKeys[i].name);
				db.apiKeys.splice(i, 1);
				return [204];
			}
		}

		if (path === '/audit-log' && method === 'GET') {
			const limit = Math.min(Math.max(Number(url.searchParams.get('limit') ?? 100) || 100, 1), 500);
			const before = url.searchParams.get('before');
			const list = before ? db.audit.filter((e) => e.id < Number(before)) : db.audit;
			return [200, { entries: list.slice(0, limit) }];
		}

		throw new HttpError(404, 'not_found', `No route ${method} ${path}`);
	}

	async function middleware(req: IncomingMessage, res: ServerResponse, next: () => void) {
		if (!req.url?.startsWith('/api/v1/') && req.url !== '/api/v1') return next();
		const url = new URL(req.url, 'http://mock');
		let status: number;
		let body: unknown;
		try {
			[status, body] = await handle(req, url);
		} catch (e) {
			const err = e instanceof HttpError ? e : new HttpError(500, 'internal', String(e));
			status = err.status;
			body = { error: { code: err.code, message: err.message } };
		}
		res.statusCode = status;
		if (body === undefined) return res.end();
		res.setHeader('Content-Type', 'application/json');
		res.end(JSON.stringify(body));
	}

	return {
		name: 'fkm-mock-api',
		apply: 'serve',
		configureServer(server) {
			server.middlewares.use(middleware);
		},
		api: { middleware }
	};
}
