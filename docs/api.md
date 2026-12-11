# fkm-proxy management API (v1)

The proxy server serves the management panel and this API on `PANEL_DOMAIN`
(production: `panel.fkmtime.com`). The panel (SvelteKit SPA) is a client of this
same API; there is no separate private API.

Base path: `/api/v1`. All bodies are JSON (`Content-Type: application/json`).
Timestamps are RFC 3339 strings in UTC. Byte counts are integers.

## Authentication

Every `/api/v1` route except `GET /api/v1/health` needs one of:

1. **API key**: `Authorization: Bearer fkm_<43 chars base64url>`.
   Keys are created in the panel or through the API, shown once, and stored
   server-side only as a SHA-256 hash.
2. **Cloudflare Access session** (the panel in a browser): a Cloudflare Access
   JWT in the `Cf-Access-Jwt-Assertion` header or the `CF_Authorization` cookie.
   The server verifies the RS256 signature against
   `https://<CF_ACCESS_TEAM_DOMAIN>/cdn-cgi/access/certs`, the `aud` claim
   against `CF_ACCESS_AUD`, `exp`/`nbf`, and `iss == https://<CF_ACCESS_TEAM_DOMAIN>`.
   An Access session has every scope.
   - State-changing requests (`POST`, `PATCH`, `DELETE`) authenticated by the
     **cookie** must also send `X-Requested-With: fkm-panel` (CSRF guard: a
     cross-site form or `fetch` cannot add it without a CORS preflight, and the
     API sends no CORS headers).
     A cookie-authenticated `POST`/`PATCH`/`DELETE` without that header gets
     `403` with error code `forbidden`. Cloudflare also adds the assertion
     header to browser requests, so any request carrying the `CF_Authorization`
     cookie counts as cookie-authenticated.

If both are present, the API key wins. Missing/invalid auth → `401`.
Missing scope → `403`.

### Scopes

Each API key holds a non-empty set of scopes, chosen when it is created:

| Scope | Allows |
|---|---|
| `tunnels:read` | `GET /tunnels`, `GET /tunnels/{name}` |
| `tunnels:write` | `POST /tunnels` (also needs `tunnels:tokens`, since it returns the new token), `PATCH`/`DELETE /tunnels/{name}`, `POST /tunnels/{name}/disconnect` |
| `tunnels:tokens` | `GET /tunnels/{name}/token`, `POST /tunnels/{name}/rotate-token` |
| `stats:read` | `GET /stats`, `GET /tunnels/{name}/stats` |
| `api_keys:manage` | `GET`/`POST /api-keys`, `DELETE /api-keys/{id}` |
| `audit:read` | `GET /audit-log` |

`/health` needs no auth; `/me` and `/server` need any valid identity.

**Escalation guard.** With `api_keys:manage`, a key can only create keys whose
scopes are a subset of its own, and can only revoke such keys; otherwise `403`.
A key that expires can only create keys that expire no later than itself (`403`).
An empty or unknown scope list is `400`.

## Errors

Non-2xx responses have this body:

```json
{ "error": { "code": "tunnel_exists", "message": "Tunnel \"wls\" already exists" } }
```

Codes and their statuses: `bad_request` (400; 413 for bodies over 64 KiB,
415 for a missing JSON content type), `invalid_name` (400), `reserved_name`
(400), `unauthorized` (401), `forbidden` (403), `not_found` (404),
`tunnel_exists` (409), `internal` (500).

Limits: tunnel `description` at most 500 characters, API key `name` 1–64
characters.

## Objects

### Tunnel

```json
{
  "name": "wls",
  "domain": "wls.fkmtime.com",
  "description": "Warsaw competition",
  "created_at": "2026-12-11T10:00:00Z",
  "last_connected_at": "2026-12-07T23:10:00Z",
  "online": true,
  "connector": {
    "remote_addr": "185.247.137.171:48731",
    "transport": "tcp",
    "version": "0.3.0",
    "connected_at": "2026-12-11T09:00:00Z",
    "own_ssl": false,
    "redirect_ssl": true,
    "ssh_enabled": false
  },
  "totals": { "bytes_in": 123, "bytes_out": 456, "requests": 7 },
  "rate": { "bytes_in": 2048, "bytes_out": 51200 }
}
```

- `name`: the subdomain label, the tunnel's id in URLs. Must match
  `^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`. The panel's own label is reserved.
- `domain` is always `<name>.<DOMAIN>`.
- `connector` is `null` when offline. `transport` is `tcp` or `quic`.
- `last_connected_at` is `null` if it never connected.
- `totals` count since the tunnel was created: `bytes_in` = bytes from visitors
  to the connector, `bytes_out` = bytes from the connector to visitors,
  `requests` = proxied connections (HTTP/HTTPS connections and SSH sessions).
- `rate`: live throughput in bytes per second (integers), averaged over the
  last ~5 s and updated every second; zeros when offline or idle. Polling
  `GET /tunnels` every few seconds is cheap and is how the panel shows it.
- The connector token is **not** part of this object. It is returned only by
  create, rotate and `GET /tunnels/{name}/token`.

### ApiKey

```json
{
  "id": "6f1c…",
  "name": "fkmtime-backend",
  "scopes": ["tunnels:read", "stats:read"],
  "prefix": "fkm_Ab12",
  "created_at": "…",
  "created_by": "someone@example.com",
  "last_used_at": "…",
  "expires_at": null
}
```

### Series point

```json
{ "t": "2026-12-11T10:00:00Z", "bytes_in": 0, "bytes_out": 0, "requests": 0, "connectors_online": 1 }
```

`t` is the bucket start. Counters are totals within the bucket;
`connectors_online` is the max seen in the bucket (for a single tunnel: 0 or 1).

Ranges and bucket sizes: `24h` → 5-minute buckets, `7d` → 1-hour buckets,
`30d` → 6-hour buckets. Empty buckets are returned as zeros so the series is
continuous.

## Endpoints

### Meta

| Method | Path | Scope | Response |
|---|---|---|---|
| GET | `/health` | none | `{ "ok": true, "version": "0.4.0" }` |
| GET | `/me` | any | `{ "auth": "access" \| "api_key", "identity": "<email or key name>", "scopes": [Scope] }` |
| GET | `/server` | any | `{ "domain": "fkmtime.com", "panel_domain": "panel.fkmtime.com", "connector_port": 6969, "ssh_port": 2020, "http_port": 80, "https_port": 443, "version": "0.4.0", "started_at": "…" }` |

`ssh_port` is `null` when SSH is disabled.

### Tunnels

| Method | Path | Scope | Body | Response |
|---|---|---|---|---|
| GET | `/tunnels` | `tunnels:read` | | `{ "tunnels": [Tunnel] }` sorted by name |
| POST | `/tunnels` | `tunnels:write` + `tunnels:tokens` | `{ "name": "wls", "description"?: "…" }` | `201 { "tunnel": Tunnel, "token": "<decimal u128>" }` |
| GET | `/tunnels/{name}` | `tunnels:read` | | `{ "tunnel": Tunnel }` |
| PATCH | `/tunnels/{name}` | `tunnels:write` | `{ "description": "…" }` | `{ "tunnel": Tunnel }` |
| DELETE | `/tunnels/{name}` | `tunnels:write` | | `204`; disconnects a live connector |
| GET | `/tunnels/{name}/token` | `tunnels:tokens` | | `{ "token": "<decimal u128>" }` |
| POST | `/tunnels/{name}/rotate-token` | `tunnels:tokens` | | `{ "token": "…" }`; old token stops working, live connector is disconnected |
| POST | `/tunnels/{name}/disconnect` | `tunnels:write` | | `204`; the connector may reconnect |
| GET | `/tunnels/{name}/stats?range=24h\|7d\|30d` | `stats:read` | | `{ "range": "24h", "bucket_seconds": 300, "series": [Point], "totals": { "bytes_in", "bytes_out", "requests" } }` |

`totals` in a stats response cover the requested range only.

### Overview stats

| Method | Path | Scope | Response |
|---|---|---|---|
| GET | `/stats?range=24h\|7d\|30d` | `stats:read` | `{ "range", "bucket_seconds", "series": [Point], "totals": {…}, "tunnels_total": 3, "connectors_online": 1, "rate": { "bytes_in", "bytes_out" }, "top_tunnels": [{ "name", "bytes_in", "bytes_out", "requests" }] }` (top 10 by bytes in+out over the range; `rate` is the sum of the tunnels' live rates) |

### API keys (`api_keys:manage`)

| Method | Path | Body | Response |
|---|---|---|---|
| GET | `/api-keys` | | `{ "api_keys": [ApiKey] }` |
| POST | `/api-keys` | `{ "name": "…", "scopes": [Scope], "expires_at"?: "…" }` | `201 { "api_key": ApiKey, "key": "fkm_…" }` (the only time the key is shown) |
| DELETE | `/api-keys/{id}` | | `204` |

### Audit log (`audit:read`)

| Method | Path | Response |
|---|---|---|
| GET | `/audit-log?limit=100&before=<id>` | `{ "entries": [{ "id": 12, "at": "…", "actor": "someone@example.com" \| "key:fkmtime-backend#6f1c2a9b", "action": "tunnel.create", "target": "wls", "ip": "1.2.3.4" }] }` newest first |

Actions: `tunnel.create`, `tunnel.update`, `tunnel.delete`, `tunnel.rotate_token`,
`tunnel.disconnect`, `api_key.create`, `api_key.delete`.

## Example

```bash
curl -s https://panel.fkmtime.com/api/v1/tunnels \
  -H "Authorization: Bearer $FKM_API_KEY"

curl -s -X POST https://panel.fkmtime.com/api/v1/tunnels \
  -H "Authorization: Bearer $FKM_API_KEY" \
  -H 'Content-Type: application/json' \
  -d '{"name":"debica","description":"Debica Open 2027"}'
```
