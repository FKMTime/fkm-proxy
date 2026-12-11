# fkm-proxy panel

SvelteKit SPA (Svelte 5, adapter-static, no SSR) for the management API in
[`../docs/api.md`](../docs/api.md). `pnpm build` writes `build/`, which the server embeds and serves
at the root of `PANEL_DOMAIN` with SPA fallback to `index.html`.

```sh
pnpm install
pnpm dev:mock          # fake API with realistic data (mock/), no server needed
                       # FKM_MOCK_SCOPES=tunnels:read,stats:read to see a narrower key's UI
FKM_DEV_API_KEY=fkm_… pnpm dev   # proxies /api to FKM_API_URL (default http://127.0.0.1:8080)
                                 # and adds the key server-side; it never reaches the bundle
pnpm check && pnpm lint && pnpm build
pnpm screenshots       # after build: serves build/ under the CSP with the mock API, runs a
                       # smoke test, fails on CSP violations, writes screenshots/
                       # (needs `pnpm exec playwright install chromium` or CHROMIUM_PATH)
```

## Content-Security-Policy

The build needs no inline scripts or styles (`scripts/csp-extract.mjs` moves SvelteKit's inline
bootstrap to a file and strips the route announcer's `style=""`, and fails the build if anything
inline is left). The server should send, for the panel host:

```
default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

`style-src 'unsafe-inline'` is not needed (charts set styles through the CSSOM, which CSP allows).
`_app/immutable/*` is content-hashed and can be cached forever; `index.html` should not be cached.
