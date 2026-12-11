<script lang="ts">
	import { resolve } from '$app/paths';
	import { page } from '$app/state';
	import { goto } from '$app/navigation';
	import { api, ApiError, errorMessage } from '#lib/api.js';
	import { can, prefs } from '#lib/session.svelte.js';
	import { LIVE_MS, pollWhileVisible, useNow } from '#lib/poll.svelte.js';
	import { bytes, datetime, duration, num, rate, relative } from '#lib/format.js';
	import type { Stats, Tunnel } from '#lib/types.js';
	import StatusBadge from '#lib/components/StatusBadge.svelte';
	import Spinner from '#lib/components/Spinner.svelte';
	import ErrorBox from '#lib/components/ErrorBox.svelte';
	import RangeSwitch from '#lib/components/RangeSwitch.svelte';
	import StatCard from '#lib/components/StatCard.svelte';
	import TrafficCharts from '#lib/components/TrafficCharts.svelte';
	import Dialog from '#lib/components/Dialog.svelte';
	import ClientCommand from '#lib/components/ClientCommand.svelte';
	import OnceNotice from '#lib/components/OnceNotice.svelte';
	import RequireScope from '#lib/components/RequireScope.svelte';

	const name = $derived(page.params.name ?? '');
	const clock = useNow();

	let tunnel = $state<Tunnel | null>(null);
	let notFound = $state(false);
	let error = $state<string | null>(null);
	let stats = $state<Stats | null>(null);
	let statsError = $state<string | null>(null);

	async function loadTunnel() {
		if (!can('tunnels:read')) return;
		const n = name;
		try {
			const t = await api.tunnel(n);
			if (n !== name) return;
			tunnel = t;
			error = null;
		} catch (e) {
			if (n !== name) return;
			if (e instanceof ApiError && e.status === 404) notFound = true;
			else error = errorMessage(e);
		}
	}

	let seq = 0;
	async function loadStats() {
		if (!can('stats:read')) return;
		const my = ++seq;
		try {
			const s = await api.tunnelStats(name, prefs.range);
			if (my !== seq) return;
			stats = s;
			statsError = null;
		} catch (e) {
			if (my === seq) statsError = errorMessage(e);
		}
	}

	$effect(() => {
		void name;
		tunnel = null;
		notFound = false;
		token = null;
		loadTunnel();
	});
	$effect(() => {
		void name;
		void prefs.range;
		loadStats();
	});
	pollWhileVisible(loadStats);
	// The tunnel object carries the live rate.
	pollWhileVisible(loadTunnel, LIVE_MS);

	// Description editing
	let editing = $state(false);
	let draft = $state('');
	let saving = $state(false);
	let saveError = $state<string | null>(null);

	async function saveDescription(e: SubmitEvent) {
		e.preventDefault();
		saving = true;
		saveError = null;
		try {
			tunnel = await api.updateTunnel(name, draft.trim());
			editing = false;
		} catch (err) {
			saveError = errorMessage(err);
		} finally {
			saving = false;
		}
	}

	// Token
	let token = $state<string | null>(null);
	let tokenBusy = $state(false);
	let tokenError = $state<string | null>(null);

	async function revealToken() {
		tokenBusy = true;
		tokenError = null;
		try {
			token = await api.tunnelToken(name);
		} catch (e) {
			tokenError = errorMessage(e);
		} finally {
			tokenBusy = false;
		}
	}

	// Confirmed actions
	type Kind = 'rotate' | 'disconnect' | 'delete';
	let kind = $state<Kind | null>(null);
	let confirmOpen = $state(false);
	let confirmText = $state('');
	let busy = $state(false);
	let actionError = $state<string | null>(null);
	let rotated = $state<string | null>(null);

	function ask(k: Kind) {
		kind = k;
		confirmText = '';
		actionError = null;
		rotated = null;
		confirmOpen = true;
	}

	async function run() {
		busy = true;
		actionError = null;
		try {
			if (kind === 'rotate') {
				rotated = await api.rotateToken(name);
				token = null;
				loadTunnel();
			} else if (kind === 'disconnect') {
				await api.disconnect(name);
				confirmOpen = false;
				loadTunnel();
			} else if (kind === 'delete') {
				await api.deleteTunnel(name);
				confirmOpen = false;
				await goto(resolve('/tunnels'));
			}
		} catch (e) {
			actionError = errorMessage(e);
		} finally {
			busy = false;
		}
	}

	const titles: Record<Kind, string> = {
		rotate: 'Rotate token',
		disconnect: 'Disconnect connector',
		delete: 'Delete tunnel'
	};
</script>

<svelte:head><title>{name} · Tunnels · fkm-proxy</title></svelte:head>

<nav class="mb-3 text-xs text-muted">
	<a class="hover:text-fg" href={resolve('/tunnels')}>Tunnels</a> / {name}
</nav>

<RequireScope scope="tunnels:read">
	{#if notFound}
		<div class="card px-6 py-12 text-center">
			<p class="font-medium">Tunnel “{name}” not found</p>
			<a class="btn mt-4" href={resolve('/tunnels')}>Back to tunnels</a>
		</div>
	{:else if !tunnel}
		{#if error}<ErrorBox message={error} retry={loadTunnel} />{:else}<Spinner />{/if}
	{:else}
		{#if error}<div class="mb-4"><ErrorBox message={error} retry={loadTunnel} /></div>{/if}
		<div class="mb-5 flex flex-wrap items-start justify-between gap-3">
			<div class="min-w-0">
				<div class="flex items-center gap-3">
					<h1 class="text-xl font-semibold">{tunnel.name}</h1>
					<StatusBadge online={tunnel.online} />
				</div>
				<a
					class="font-mono text-xs text-accent hover:underline"
					href="https://{tunnel.domain}"
					target="_blank"
					rel="noopener noreferrer"
				>
					{tunnel.domain} ↗
				</a>
			</div>
			<div class="flex flex-wrap gap-2">
				{#if can('tunnels:write')}
					<button class="btn" disabled={!tunnel.online} onclick={() => ask('disconnect')}>
						Disconnect
					</button>
				{/if}
				{#if can('tunnels:tokens')}
					<button class="btn" onclick={() => ask('rotate')}>Rotate token</button>
				{/if}
				{#if can('tunnels:write')}
					<button class="btn text-danger" onclick={() => ask('delete')}>Delete</button>
				{/if}
			</div>
		</div>

		<div class="mb-4 grid gap-4 lg:grid-cols-3">
			<section class="card p-4 lg:col-span-2">
				<div class="mb-2 flex items-center justify-between">
					<h2 class="text-sm font-semibold">Description</h2>
					{#if !editing && can('tunnels:write')}
						<button
							class="btn btn-sm"
							onclick={() => {
								draft = tunnel?.description ?? '';
								saveError = null;
								editing = true;
							}}
						>
							Edit
						</button>
					{/if}
				</div>
				{#if editing}
					<form class="space-y-2" onsubmit={saveDescription}>
						<!-- svelte-ignore a11y_autofocus -->
						<input class="input" bind:value={draft} aria-label="Description" autofocus />
						{#if saveError}<p class="text-sm text-danger" role="alert">{saveError}</p>{/if}
						<div class="flex gap-2">
							<button class="btn btn-primary btn-sm" type="submit" disabled={saving}>
								{saving ? 'Saving…' : 'Save'}
							</button>
							<button class="btn btn-sm" type="button" onclick={() => (editing = false)}>
								Cancel
							</button>
						</div>
					</form>
				{:else}
					<p class="text-sm {tunnel.description ? '' : 'text-muted'}">
						{tunnel.description || 'No description.'}
					</p>
				{/if}

				{#if can('tunnels:tokens')}
					<h2 class="mt-5 mb-2 text-sm font-semibold">Connector token</h2>
					{#if token}
						<ClientCommand {token} />
						<button class="btn btn-sm mt-2" onclick={() => (token = null)}>Hide</button>
					{:else}
						<button class="btn btn-sm" disabled={tokenBusy} onclick={revealToken}>
							{tokenBusy ? 'Loading…' : 'Reveal token'}
						</button>
						{#if tokenError}<p class="mt-2 text-sm text-danger" role="alert">{tokenError}</p>{/if}
					{/if}
				{/if}
			</section>

			<section class="card p-4">
				<h2 class="mb-3 text-sm font-semibold">Connector</h2>
				{#if tunnel.connector}
					{@const c = tunnel.connector}
					<dl class="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-sm">
						<dt class="text-muted">Remote</dt>
						<dd class="font-mono text-xs leading-5">{c.remote_addr}</dd>
						<dt class="text-muted">Transport</dt>
						<dd class="uppercase">{c.transport}</dd>
						<dt class="text-muted">Version</dt>
						<dd>{c.version}</dd>
						<dt class="text-muted">Now</dt>
						<dd class="tabular-nums">
							↓ {rate(tunnel.rate.bytes_in)} · ↑ {rate(tunnel.rate.bytes_out)}
						</dd>
						<dt class="text-muted">Connected</dt>
						<dd title={datetime(c.connected_at)}>{duration(c.connected_at, clock.now)} ago</dd>
						<dt class="text-muted">Flags</dt>
						<dd class="flex flex-wrap gap-1">
							{#each [['own SSL', c.own_ssl], ['redirect SSL', c.redirect_ssl], ['SSH', c.ssh_enabled]] as const as [l, on] (l)}
								<span
									class="rounded px-1.5 py-0.5 text-xs {on
										? 'bg-ok-soft text-ok'
										: 'bg-surface-2 text-muted line-through'}"
								>
									{l}
								</span>
							{/each}
						</dd>
					</dl>
				{:else}
					<p class="text-sm text-muted">Offline.</p>
				{/if}
				<dl
					class="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 border-t border-border pt-3 text-sm"
				>
					<dt class="text-muted">Last connected</dt>
					<dd title={datetime(tunnel.last_connected_at)}>
						{relative(tunnel.last_connected_at, clock.now)}
					</dd>
					<dt class="text-muted">Created</dt>
					<dd>{datetime(tunnel.created_at)}</dd>
					<dt class="text-muted">All-time</dt>
					<dd>
						{bytes(tunnel.totals.bytes_in)} in · {bytes(tunnel.totals.bytes_out)} out · {num(
							tunnel.totals.requests
						)} req
					</dd>
				</dl>
			</section>
		</div>

		{#if can('stats:read')}
			<div class="mb-3 flex items-center justify-between">
				<h2 class="text-base font-semibold">Traffic</h2>
				<RangeSwitch />
			</div>
			{#if statsError}<div class="mb-4">
					<ErrorBox message={statsError} retry={loadStats} />
				</div>{/if}
			{#if stats}
				<div class="mb-4 grid grid-cols-3 gap-4">
					<StatCard label="Bytes in · {stats.range}" value={bytes(stats.totals.bytes_in)} />
					<StatCard label="Bytes out · {stats.range}" value={bytes(stats.totals.bytes_out)} />
					<StatCard label="Requests · {stats.range}" value={num(stats.totals.requests)} />
				</div>
				<TrafficCharts series={stats.series} bucketSeconds={stats.bucket_seconds} single />
			{:else if !statsError}
				<Spinner />
			{/if}
		{/if}
	{/if}
</RequireScope>

<Dialog bind:open={confirmOpen} title={kind ? titles[kind] : ''} wide={!!rotated}>
	{#if rotated}
		<p class="mb-3 text-sm">
			The old token no longer works and the connector was disconnected. Restart the client with the
			new token.
		</p>
		<OnceNotice />
		<ClientCommand token={rotated} />
	{:else if kind === 'rotate'}
		<p class="text-sm">
			Generate a new token for <strong>{name}</strong>? The old token stops working immediately and
			a live connector is disconnected.
		</p>
	{:else if kind === 'disconnect'}
		<p class="text-sm">
			Disconnect the connector of <strong>{name}</strong>? It may reconnect on its own.
		</p>
	{:else if kind === 'delete'}
		<p class="text-sm">
			This deletes <strong>{name}</strong>, disconnects its connector and invalidates its token.
			Type the name to confirm.
		</p>
		<input
			class="input mt-3 font-mono"
			bind:value={confirmText}
			aria-label="Tunnel name"
			placeholder={name}
		/>
	{/if}
	{#if actionError}<p class="mt-3 text-sm text-danger" role="alert">{actionError}</p>{/if}
	{#snippet footer()}
		{#if rotated}
			<button class="btn" onclick={() => (confirmOpen = false)}>Done</button>
		{:else}
			<button class="btn" onclick={() => (confirmOpen = false)}>Cancel</button>
			<button
				class="btn btn-danger"
				disabled={busy || (kind === 'delete' && confirmText !== name)}
				onclick={run}
			>
				{kind === 'rotate' ? 'Rotate' : kind === 'delete' ? 'Delete' : 'Disconnect'}
			</button>
		{/if}
	{/snippet}
</Dialog>
