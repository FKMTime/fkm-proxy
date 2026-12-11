export const ALL_SCOPES = [
	'tunnels:read',
	'tunnels:write',
	'tunnels:tokens',
	'stats:read',
	'api_keys:manage',
	'audit:read'
] as const;
export type Scope = (typeof ALL_SCOPES)[number];

// Realistic fake data for the mock API.
export type Range = '24h' | '7d' | '30d';

const now = Date.now();
const ago = (s: number) => new Date(now - s * 1000).toISOString();
const H = 3600;
const D = 86400;

function connector(
	remote: string,
	transport: 'tcp' | 'quic',
	since: number,
	flags: [boolean, boolean, boolean]
) {
	return {
		remote_addr: remote,
		transport,
		version: transport === 'quic' ? '0.4.0' : '0.3.0',
		connected_at: ago(since),
		own_ssl: flags[0],
		redirect_ssl: flags[1],
		ssh_enabled: flags[2]
	};
}

type Connector = ReturnType<typeof connector>;

export interface MockApiKey {
	id: string;
	name: string;
	scopes: Scope[];
	prefix: string;
	created_at: string;
	created_by: string;
	last_used_at: string | null;
	expires_at: string | null;
}

export interface MockTunnel {
	name: string;
	domain: string;
	description: string;
	created_at: string;
	last_connected_at: string | null;
	online: boolean;
	connector: Connector | null;
	totals: { bytes_in: number; bytes_out: number; requests: number };
	token: string;
	/** Share of overall traffic (mock only). */
	weight: number;
}

export function createData() {
	const domain = 'fkmtime.com';
	const t = (
		name: string,
		description: string,
		createdDaysAgo: number,
		weight: number,
		conn: Connector | null,
		lastConnected: number | null
	): MockTunnel => ({
		name,
		domain: `${name}.${domain}`,
		description,
		created_at: ago(createdDaysAgo * D),
		last_connected_at: conn
			? conn.connected_at
			: lastConnected === null
				? null
				: ago(lastConnected),
		online: !!conn,
		connector: conn,
		totals: {
			bytes_in: Math.round(weight * 3.1e10 * (createdDaysAgo / 30)),
			bytes_out: Math.round(weight * 2.4e11 * (createdDaysAgo / 30)),
			requests: Math.round(weight * 1.9e6 * (createdDaysAgo / 30))
		},
		token: String(
			BigInt(Math.floor(Math.random() * 1e15)) * 1000000000000000000000n + 123456789012345678901n
		),
		weight
	});

	const tunnels: MockTunnel[] = [
		t(
			'debica',
			'Debica Open 2027',
			40,
			0.26,
			connector('91.231.24.12:51344', 'quic', 3 * H + 1200, [false, true, false]),
			null
		),
		t('gdansk-cup', 'Gdańsk Cup — scoreboard', 90, 0.08, null, 9 * D),
		t('krakow', 'Kraków regional', 120, 0.14, null, 2 * D + 5 * H),
		t('poznan-open', '', 2, 0, null, null),
		t(
			'staging',
			'Staging for fkmtime web',
			300,
			0.05,
			connector('10.12.0.4:40022', 'tcp', 26 * D, [true, false, true]),
			null
		),
		t('timer-lab', 'Hardware timer test bench', 15, 0.02, null, 3 * H),
		t(
			'wls',
			'Warsaw competition',
			200,
			0.45,
			connector('185.247.137.171:48731', 'tcp', 5 * D + 2 * H, [false, true, false]),
			null
		)
	];

	const server = {
		domain,
		panel_domain: `panel.${domain}`,
		connector_port: 6969,
		ssh_port: 2020,
		http_port: 80,
		https_port: 443,
		version: '0.4.0',
		started_at: ago(26 * D + 600)
	};

	const apiKeys: MockApiKey[] = [
		{
			id: '6f1c2a0e-5d1b-4c2e-9a77-1b2f3c4d5e6f',
			name: 'fkmtime-backend',
			scopes: ['tunnels:read', 'tunnels:write', 'tunnels:tokens', 'stats:read'],
			prefix: 'fkm_Ab12',
			created_at: ago(80 * D),
			created_by: 'filip@example.com',
			last_used_at: ago(240),
			expires_at: null
		},
		{
			id: '9a3e7b11-0c4d-4e5f-8a9b-0c1d2e3f4a5b',
			name: 'grafana-scraper',
			scopes: ['tunnels:read', 'stats:read'],
			prefix: 'fkm_x9Qe',
			created_at: ago(30 * D),
			created_by: 'ops@example.com',
			last_used_at: ago(2 * D),
			expires_at: new Date(now + 60 * D * 1000).toISOString()
		},
		{
			id: 'c0ffee00-1111-4222-8333-444455556666',
			name: 'ci-deploy',
			scopes: [...ALL_SCOPES],
			prefix: 'fkm_Zz07',
			created_at: ago(200 * D),
			created_by: 'filip@example.com',
			last_used_at: null,
			expires_at: ago(10 * D)
		}
	];

	const actions = [
		['tunnel.create', 'poznan-open'],
		['tunnel.update', 'debica'],
		['tunnel.disconnect', 'krakow'],
		['tunnel.rotate_token', 'wls'],
		['api_key.create', 'grafana-scraper'],
		['tunnel.delete', 'old-event'],
		['tunnel.create', 'timer-lab'],
		['api_key.delete', 'temp-key']
	];
	const audit = Array.from({ length: 137 }, (_, i) => {
		const [action, target] = actions[i % actions.length];
		return {
			id: 137 - i,
			at: ago(i * 7 * H + 1800),
			actor:
				i % 3 === 0 ? 'key:fkmtime-backend' : i % 3 === 1 ? 'filip@example.com' : 'ops@example.com',
			action,
			target,
			ip: i % 3 === 0 ? '10.0.0.7' : `185.247.137.${(i * 37) % 250}`
		};
	});

	return { tunnels, server, apiKeys, audit };
}

/** Deterministic noise in [0, 1). */
function noise(n: number) {
	const x = Math.sin(n * 12.9898) * 43758.5453;
	return x - Math.floor(x);
}

/**
 * Series ending at the current bucket. Traffic follows a daily curve with evening peaks, more on
 * weekends (competitions), scaled by each tunnel's weight; connectors_online follows the
 * tunnels' connect history roughly.
 */
export function seriesFor(
	db: ReturnType<typeof createData>,
	seconds: number,
	bucket: number,
	name?: string,
	weight?: number
) {
	const end = Math.floor(Date.now() / 1000 / bucket) * bucket;
	const start = end - seconds + bucket;
	const tunnels = name ? db.tunnels.filter((t) => t.name === name) : db.tunnels;
	const scale = (bucket / 3600) * 1.0;
	const points = [];
	for (let ts = start; ts <= end; ts += bucket) {
		const d = new Date(ts * 1000);
		const hour = d.getUTCHours() + d.getUTCMinutes() / 60;
		const day = d.getUTCDay();
		const daily = 0.15 + Math.max(0, Math.sin(((hour - 7) / 24) * 2 * Math.PI)) ** 1.5;
		const weekend = day === 0 || day === 6 ? 2.2 : 1;
		let bytesIn = 0,
			bytesOut = 0,
			requests = 0,
			online = 0;
		for (const t of tunnels) {
			const w = weight ?? t.weight;
			const seed = ts / bucket + t.name.length * 1000;
			const connected = isOnlineAt(t, ts);
			if (connected) online++;
			if (!connected || w === 0) continue;
			const k = w * daily * weekend * scale * (0.6 + 0.8 * noise(seed));
			bytesIn += Math.round(k * 3.5e7);
			bytesOut += Math.round(k * 2.8e8 * (0.7 + 0.6 * noise(seed + 7)));
			requests += Math.round(k * 2100);
		}
		points.push({
			t: d.toISOString(),
			bytes_in: bytesIn,
			bytes_out: bytesOut,
			requests,
			connectors_online: online
		});
	}
	return points;
}

function isOnlineAt(t: MockTunnel, ts: number) {
	const ms = ts * 1000;
	if (new Date(t.created_at).getTime() > ms) return false;
	const salt = t.name.length * 7 + t.name.charCodeAt(0);
	// Earlier history: 4-hour blocks, connected about half the time.
	const history = () => noise(Math.floor(ts / 14400) + salt) > 0.45;
	if (t.online && t.connector) {
		const since = new Date(t.connector.connected_at).getTime();
		if (ms >= since) return true;
		// Short gap right before the current session (it reconnected).
		if (ms > since - 2 * 3600_000) return false;
		return history();
	}
	if (!t.last_connected_at) return false;
	const last = new Date(t.last_connected_at).getTime();
	if (ms > last) return false;
	// The last session lasted 6–36 hours.
	if (ms > last - (6 + 30 * noise(salt)) * 3600_000) return true;
	return history();
}
