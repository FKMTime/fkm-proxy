import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import tailwindcss from '@tailwindcss/vite';
import { defineConfig, loadEnv, type PluginOption, type ProxyOptions } from 'vite';

export default defineConfig(async ({ mode }) => {
	// Server-side only: these never reach the client bundle (no VITE_ prefix, not referenced in src/).
	const env = { ...loadEnv(mode, process.cwd(), 'FKM_'), ...process.env };
	const apiUrl = env.FKM_API_URL || 'http://127.0.0.1:8080';
	const apiKey = env.FKM_DEV_API_KEY;

	const plugins: PluginOption[] = [
		tailwindcss(),
		sveltekit({
			compilerOptions: {
				runes: ({ filename }) =>
					filename.split(/[/\\]/).includes('node_modules') ? undefined : true
			},
			adapter: adapter({ fallback: 'index.html' }),
			// Absolute asset paths: index.html is served for every SPA route.
			paths: { relative: false }
		})
	];

	if (mode === 'mock') {
		// Dev-only fake API; loaded by the dev server, never bundled into the app.
		const { mockApi } = await import('./mock/plugin.ts');
		plugins.unshift(mockApi({ role: env.FKM_MOCK_ROLE === 'tunnels' ? 'tunnels' : 'admin' }));
	}

	const apiProxy: ProxyOptions = {
		target: apiUrl,
		changeOrigin: true,
		configure(proxy) {
			proxy.on('proxyReq', (req) => {
				if (apiKey) req.setHeader('Authorization', `Bearer ${apiKey}`);
			});
		}
	};

	return {
		plugins,
		server: { proxy: mode === 'mock' ? undefined : { '/api': apiProxy } }
	};
});
