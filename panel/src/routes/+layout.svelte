<script lang="ts">
	import { resolve } from '$app/paths';
	import '../app.css';
	import { page } from '$app/state';
	import { api, errorMessage } from '#lib/api.js';
	import { auth, can, session } from '#lib/session.svelte.js';
	import { SCOPES, type Scope } from '#lib/types.js';
	import Spinner from '#lib/components/Spinner.svelte';

	let { children } = $props();

	let loadError = $state<string | null>(null);

	async function loadSession() {
		loadError = null;
		try {
			const [me, server] = await Promise.all([api.me(), api.server()]);
			session.me = me;
			session.server = server;
		} catch (e) {
			loadError = errorMessage(e);
		}
	}
	loadSession();

	const NAV: { href: '/' | '/tunnels' | '/api-keys' | '/audit'; label: string; scope: Scope }[] = [
		{ href: '/', label: 'Overview', scope: 'stats:read' },
		{ href: '/tunnels', label: 'Tunnels', scope: 'tunnels:read' },
		{ href: '/api-keys', label: 'API keys', scope: 'api_keys:manage' },
		{ href: '/audit', label: 'Audit log', scope: 'audit:read' }
	];
	const nav = $derived(NAV.filter((n) => can(n.scope)));
	const fullAccess = $derived(session.me?.scopes.length === SCOPES.length);

	function active(href: string) {
		const p = page.url.pathname;
		return href === '/' ? p === '/' : p === href || p.startsWith(href + '/');
	}
</script>

<div class="min-h-screen">
	<header class="border-b border-border bg-surface">
		<div class="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-2.5">
			<a href={resolve('/')} class="flex items-center gap-2 font-semibold">
				<img src="/favicon.svg" alt="" class="size-6" />
				fkm-proxy
			</a>
			<nav class="flex gap-1" aria-label="Main">
				{#each nav as item (item.href)}
					<a
						href={resolve(item.href)}
						class="rounded-md px-2.5 py-1.5 text-sm {active(item.href)
							? 'bg-surface-2 font-medium text-fg'
							: 'text-muted hover:text-fg'}"
						aria-current={active(item.href) ? 'page' : undefined}
					>
						{item.label}
					</a>
				{/each}
			</nav>
			<div class="ml-auto flex items-center gap-3 text-xs text-muted">
				{#if session.server}
					<span title="Server started {session.server.started_at}">
						server v{session.server.version}
					</span>
				{/if}
				{#if session.me}
					<span class="flex items-center gap-1.5">
						<span class="text-fg">{session.me.identity}</span>
						<span
							class="rounded bg-surface-2 px-1.5 py-0.5 font-medium"
							title={session.me.scopes.join(', ')}
						>
							{fullAccess ? 'full access' : `${session.me.scopes.length} scopes`}
						</span>
					</span>
				{/if}
			</div>
		</div>
	</header>

	{#if auth.forbidden}
		<div class="border-b border-danger/40 bg-danger-soft" role="alert">
			<div class="mx-auto flex max-w-7xl items-center justify-between gap-3 px-4 py-2 text-sm">
				<span>
					<strong>Access denied.</strong>
					{auth.forbidden}
				</span>
				<button class="btn btn-sm" onclick={() => (auth.forbidden = null)}>Dismiss</button>
			</div>
		</div>
	{/if}

	<main class="mx-auto max-w-7xl px-4 py-6">
		{#if session.me && session.server}
			{@render children()}
		{:else if loadError && !auth.expired}
			<div class="card mx-auto max-w-md p-6 text-center">
				<h1 class="text-base font-semibold">Cannot reach the panel API</h1>
				<p class="mt-1 text-sm text-muted">{loadError}</p>
				<button class="btn mt-4" onclick={loadSession}>Retry</button>
			</div>
		{:else if !auth.expired}
			<Spinner />
		{/if}
	</main>
</div>

{#if auth.expired}
	<div class="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4">
		<div
			class="card max-w-sm p-6 text-center shadow-xl"
			role="alertdialog"
			aria-labelledby="expired-title"
		>
			<h2 id="expired-title" class="text-base font-semibold">Session expired</h2>
			<p class="mt-1 text-sm text-muted">Reload to sign in again.</p>
			<button class="btn btn-primary mt-4" onclick={() => location.reload()}>Reload</button>
		</div>
	</div>
{/if}
