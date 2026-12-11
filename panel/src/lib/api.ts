import type {
	ApiKey,
	AuditEntry,
	Me,
	OverviewStats,
	Range,
	Scope,
	ServerInfo,
	Stats,
	Tunnel
} from './types';
import { auth } from './session.svelte';

export class ApiError extends Error {
	constructor(
		public status: number,
		public code: string,
		message: string
	) {
		super(message);
	}
}

const BASE = '/api/v1';

async function request<T>(method: string, path: string, body?: unknown): Promise<T> {
	const headers: Record<string, string> = { Accept: 'application/json' };
	// CSRF guard required by the server for cookie-authenticated state changes.
	if (method !== 'GET') headers['X-Requested-With'] = 'fkm-panel';
	if (body !== undefined) headers['Content-Type'] = 'application/json';

	let res: Response;
	try {
		res = await fetch(BASE + path, {
			method,
			headers,
			credentials: 'same-origin',
			body: body === undefined ? undefined : JSON.stringify(body)
		});
	} catch {
		throw new ApiError(0, 'network', 'Network error: could not reach the server');
	}

	if (res.status === 204) return undefined as T;

	let data: unknown = null;
	const text = await res.text();
	if (text) {
		try {
			data = JSON.parse(text);
		} catch {
			// Not JSON (e.g. an HTML login page from a proxy).
		}
	}

	if (!res.ok) {
		const err = (data as { error?: { code?: string; message?: string } } | null)?.error;
		const e = new ApiError(
			res.status,
			err?.code ?? 'http_' + res.status,
			err?.message ?? `${res.status} ${res.statusText || 'request failed'}`
		);
		if (res.status === 401) auth.expired = true;
		if (res.status === 403) auth.forbidden = e.message;
		throw e;
	}
	if (data === null) throw new ApiError(res.status, 'bad_response', 'Unexpected response');
	return data as T;
}

const enc = encodeURIComponent;

export const api = {
	me: () => request<Me>('GET', '/me'),
	server: () => request<ServerInfo>('GET', '/server'),
	stats: (range: Range) => request<OverviewStats>('GET', `/stats?range=${range}`),

	tunnels: async () => (await request<{ tunnels: Tunnel[] }>('GET', '/tunnels')).tunnels,
	tunnel: async (name: string) =>
		(await request<{ tunnel: Tunnel }>('GET', `/tunnels/${enc(name)}`)).tunnel,
	createTunnel: (name: string, description?: string) =>
		request<{ tunnel: Tunnel; token: string }>('POST', '/tunnels', {
			name,
			...(description ? { description } : {})
		}),
	updateTunnel: async (name: string, description: string) =>
		(await request<{ tunnel: Tunnel }>('PATCH', `/tunnels/${enc(name)}`, { description })).tunnel,
	deleteTunnel: (name: string) => request<void>('DELETE', `/tunnels/${enc(name)}`),
	tunnelToken: async (name: string) =>
		(await request<{ token: string }>('GET', `/tunnels/${enc(name)}/token`)).token,
	rotateToken: async (name: string) =>
		(await request<{ token: string }>('POST', `/tunnels/${enc(name)}/rotate-token`)).token,
	disconnect: (name: string) => request<void>('POST', `/tunnels/${enc(name)}/disconnect`),
	tunnelStats: (name: string, range: Range) =>
		request<Stats>('GET', `/tunnels/${enc(name)}/stats?range=${range}`),

	apiKeys: async () => (await request<{ api_keys: ApiKey[] }>('GET', '/api-keys')).api_keys,
	createApiKey: (name: string, scopes: Scope[], expires_at?: string) =>
		request<{ api_key: ApiKey; key: string }>('POST', '/api-keys', {
			name,
			scopes,
			...(expires_at ? { expires_at } : {})
		}),
	deleteApiKey: (id: string) => request<void>('DELETE', `/api-keys/${enc(id)}`),

	auditLog: async (before?: number, limit = 100) =>
		(
			await request<{ entries: AuditEntry[] }>(
				'GET',
				`/audit-log?limit=${limit}${before !== undefined ? `&before=${before}` : ''}`
			)
		).entries
};

export function errorMessage(e: unknown): string {
	if (e instanceof ApiError) return e.message;
	if (e instanceof Error) return e.message;
	return String(e);
}
