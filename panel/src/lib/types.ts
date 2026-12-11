export type Scope =
	| 'tunnels:read'
	| 'tunnels:write'
	| 'tunnels:tokens'
	| 'stats:read'
	| 'api_keys:manage'
	| 'audit:read';

/** Every scope, in docs/api.md order, with what it allows. */
export const SCOPES: { scope: Scope; description: string }[] = [
	{ scope: 'tunnels:read', description: 'List tunnels and view their details' },
	{ scope: 'tunnels:write', description: 'Create, edit, delete and disconnect tunnels' },
	{ scope: 'tunnels:tokens', description: 'Reveal and rotate connector tokens' },
	{ scope: 'stats:read', description: 'Traffic statistics' },
	{ scope: 'api_keys:manage', description: 'Create and revoke API keys' },
	{ scope: 'audit:read', description: 'Read the audit log' }
];

export const SCOPE_PRESETS: { label: string; scopes: Scope[] }[] = [
	{ label: 'Read-only', scopes: ['tunnels:read', 'stats:read'] },
	{
		label: 'Tunnel manager',
		scopes: ['tunnels:read', 'tunnels:write', 'tunnels:tokens', 'stats:read']
	},
	{ label: 'Full access', scopes: SCOPES.map((s) => s.scope) }
];
export type Range = '24h' | '7d' | '30d';
export const RANGES: Range[] = ['24h', '7d', '30d'];

export interface Connector {
	remote_addr: string;
	transport: 'tcp' | 'quic';
	version: string;
	connected_at: string;
	own_ssl: boolean;
	redirect_ssl: boolean;
	ssh_enabled: boolean;
}

export interface Totals {
	bytes_in: number;
	bytes_out: number;
	requests: number;
}

/** Live throughput in bytes per second. */
export interface Rate {
	bytes_in: number;
	bytes_out: number;
}

export interface Tunnel {
	name: string;
	domain: string;
	description: string;
	created_at: string;
	last_connected_at: string | null;
	online: boolean;
	connector: Connector | null;
	totals: Totals;
	rate: Rate;
}

export interface ApiKey {
	id: string;
	name: string;
	scopes: Scope[];
	prefix: string;
	created_at: string;
	created_by: string;
	last_used_at: string | null;
	expires_at: string | null;
}

export interface Point extends Totals {
	t: string;
	connectors_online: number;
}

export interface Stats {
	range: Range;
	bucket_seconds: number;
	series: Point[];
	totals: Totals;
}

export interface OverviewStats extends Stats {
	tunnels_total: number;
	connectors_online: number;
	rate: Rate;
	top_tunnels: (Totals & { name: string })[];
}

export interface Me {
	auth: 'access' | 'api_key';
	identity: string;
	scopes: Scope[];
}

export interface ServerInfo {
	domain: string;
	panel_domain: string;
	connector_port: number;
	ssh_port: number;
	http_port: number;
	https_port: number;
	version: string;
	started_at: string;
}

export interface AuditEntry {
	id: number;
	at: string;
	actor: string;
	action: string;
	target: string;
	ip: string;
}

/** Tunnel name rule from docs/api.md. */
export const TUNNEL_NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
