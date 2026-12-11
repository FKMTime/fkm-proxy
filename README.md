# FKM-PROXY
Simple yet powerful proxy for http(s) traffic (can also handle websockets).


## Features
- TCP proxy (all kinds of http(s) traffic - like websockets, http/2, etc.)
- E2E encryption (while using own https certificate on own domain)
- Tunneling is done using TLS for secure connection between proxy server and client


## How to setup E2E encryption:
While doing this, proxy server won't be able to see any plain-text traffic from and to your client.
All traffic will be encrypted using your own ssl on your own local webserver (fkm-proxy-client isn't using your generated cert).

1. Add `CNAME` record to your domain pointing to `vps.filipton.space` (this is my primary proxy server)
2. Generate certificate for your domain (using for example lets encrypt - with DNS verification)
3. Setup your webserver to use that certificate (for example nginx)
4. Pass `--ssl-addr` argument with ip:port to your webserver(https) (for example localhost:443)
> [!IMPORTANT]
> --ssl-addr isn't overwriting --addr, so you need to pass both addresses in that case

> [!NOTE]
> If you are using https redirection (from fkm-proxy-client binary), you also need to set `--addr` argument (you can set anything, it won't be used)

## Server

### Configuration
All options can be passed as flags or environment variables (a `.env` file is read too).

| Variable | Default | Description |
|---|---|---|
| `DOMAIN` | (required) | Tunnels are served on `<name>.<DOMAIN>` |
| `PANEL_DOMAIN` | `DOMAIN` | Host serving the management panel and API. If it is `<label>.<DOMAIN>`, that label can't be used as a tunnel name |
| `CONFIG_PATH` | `./data` | Certificates (`certs.pem`, `privkey.pem`), `ssh.key` and the database `fkm-proxy.db` |
| `BIND_NONSSL` / `BIND_SSL` | `127.0.0.1:80` / `127.0.0.1:443` | Visitor listeners (HTTP / HTTPS) |
| `DISPLAY_NONSSL_PORT` / `DISPLAY_SSL_PORT` | bind ports | Ports shown to clients and used in redirects (when behind another proxy) |
| `BIND_CONNECTOR` | `0.0.0.0:6969` | Client (connector) listener, TCP and QUIC |
| `BIND_SSH` | `127.0.0.1:2222` | SSH listener |
| `TUNNEL_TIMEOUT` | `10000` | Milliseconds a client has to open a requested tunnel |
| `CF_ACCESS_TEAM_DOMAIN` | | Cloudflare Access team domain (e.g. `myteam.cloudflareaccess.com`) for panel logins |
| `CF_ACCESS_AUD` | | Audience tag of the Cloudflare Access application |
| `RUST_LOG` | `info` | Log filter, e.g. `debug` or `fkm_proxy_server=debug` |

Without `CF_ACCESS_TEAM_DOMAIN`/`CF_ACCESS_AUD` the panel login is disabled and only API keys work.

On first start, an existing `domains.json` (pre-0.4) is imported into the database: entries named
`<name>.<DOMAIN>` keep their tokens, anything else is skipped and logged. The file is then renamed to
`domains.json.imported`.

### Management API
Tunnels, tokens, API keys, stats and the audit log are managed through the panel or the HTTP API on
`PANEL_DOMAIN`, documented in [docs/api.md](docs/api.md).

Keys are normally created in the panel. For local development, create one from the CLI (it prints the key once;
`--scope tunnels:read --scope stats:read` picks scopes instead of `--all-scopes`):
```bash
fkm-proxy-server create-api-key --name admin --all-scopes
```

### Dev
To run a dev server with a generated self-signed certificate:
```bash
BIND_NONSSL=0.0.0.0:8080 BIND_SSL=0.0.0.0:8443 cargo run --bin fkm-proxy-server -- --domain testlocal.filipton.space --generate-cert
```

> [!NOTE]
> *.testlocal.filipton.space is pointing to 127.0.0.1. You can also just use localhost as your domain.

Create an API key and a tunnel:
```bash
KEY=$(cargo run -q --bin fkm-proxy-server -- create-api-key --name dev --all-scopes)
curl -sk -X POST https://testlocal.filipton.space:8443/api/v1/tunnels \
  -H "Authorization: Bearer $KEY" -H 'Content-Type: application/json' \
  -d '{"name":"test"}'
```

It returns the tunnel and its token:
```json
{"tunnel":{"name":"test","domain":"test.testlocal.filipton.space",...},"token":"178744005062729538121086180162812072708"}
```

The panel is a SvelteKit app in `panel/`; `pnpm build` there before `cargo build` embeds it into the server
binary (the Docker image does this).

### Tests and benchmarks
`cargo test` includes end-to-end tests in `tests/network.rs`: real server and client processes with a
fault-injecting relay on the connector link (latency, jitter, shared bandwidth cap, UDP loss, blackhole,
RST/FIN cuts, flaps). The real-outage tests drop packets with `tc netem` and run only with passwordless
`sudo` (they skip themselves otherwise; `FKM_NETEM=0` skips them too).

Benchmarks (time to first byte and throughput for TCP and QUIC on bad links; TCP loss rows need netem):
```bash
cargo test --release --test bench -- --ignored --nocapture
```


### Client
To run client (using custom proxy server) use this command:
```bash
cargo run --bin fkm-proxy-client -- --token 178744005062729538121086180162812072708 -a 127.0.0.1:5000 -p localhost:6969
```
> [!NOTE]  
> Change your `TOKEN` to values previously generated on server.

> [!IMPORTANT]
> You can specify Proxy ip using `-p` argument (by default proxy server is running on port 6969)


While running your client, you can easily see your access url's:
```
Access through:
 - http://test.testlocal.filipton.space:8080
 - https://test.testlocal.filipton.space:8443
```
