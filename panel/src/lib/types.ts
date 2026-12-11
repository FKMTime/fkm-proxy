export type Role = 'admin' | 'tunnels';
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
	role: Role;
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
	role: Role;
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
