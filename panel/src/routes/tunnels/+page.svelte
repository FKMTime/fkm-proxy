<script lang="ts">
	import { resolve } from '$app/paths';
	import { api, errorMessage } from '#lib/api.js';
	import { LIVE_MS, pollWhileVisible, useNow } from '#lib/poll.svelte.js';
	import { bytes, num, rate, relative, datetime } from '#lib/format.js';
	import type { Tunnel } from '#lib/types.js';
	import StatusBadge from '#lib/components/StatusBadge.svelte';
	import Spinner from '#lib/components/Spinner.svelte';
	import ErrorBox from '#lib/components/ErrorBox.svelte';
	import CreateTunnelDialog from '#lib/components/CreateTunnelDialog.svelte';
	import Dialog from '#lib/components/Dialog.svelte';
	import RequireScope from '#lib/components/RequireScope.svelte';
	import { can } from '#lib/session.svelte.js';

	let tunnels = $state<Tunnel[] | null>(null);
	let error = $state<string | null>(null);
	let query = $state('');
	let status = $state<'all' | 'online' | 'offline'>('all');
	let createOpen = $state(false);
	const clock = useNow();

	async function load() {
		if (!can('tunnels:read')) return;
		try {
			tunnels = await api.tunnels();
			error = null;
		} catch (e) {
			error = errorMessage(e);
		}
	}
	load();
	// The list carries the live rates, so it refreshes at the live interval.
	pollWhileVisible(load, LIVE_MS);

	const filtered = $derived.by(() => {
		const q = query.trim().toLowerCase();
		return (tunnels ?? []).filter(
			(t) =>
				(status === 'all' || (status === 'online') === t.online) &&
				(!q ||
					t.name.includes(q) ||
					t.description.toLowerCase().includes(q) ||
					t.domain.includes(q))
		);
	});
	const onlineCount = $derived(tunnels?.filter((t) => t.online).length ?? 0);
	// Creating returns the new token, so the server also requires tunnels:tokens.
	const canCreate = $derived(can('tunnels:write') && can('tunnels:tokens'));

	// Row actions
	let pending = $state<{ kind: 'disconnect' | 'delete'; tunnel: Tunnel } | null>(null);
	let confirmOpen = $state(false);
	let confirmText = $state('');
	let actionBusy = $state(false);
	let actionError = $state<string | null>(null);

	function ask(kind: 'disconnect' | 'delete', tunnel: Tunnel) {
		pending = { kind, tunnel };
		confirmText = '';
		actionError = null;
		confirmOpen = true;
	}

	async function runAction() {
		if (!pending) return;
		actionBusy = true;
		actionError = null;
		try {
			if (pending.kind === 'delete') await api.deleteTunnel(pending.tunnel.name);
			else await api.disconnect(pending.tunnel.name);
			confirmOpen = false;
			await load();
		} catch (e) {
			actionError = errorMessage(e);
		} finally {
			actionBusy = false;
		}
	}
</script>

<svelte:head><title>Tunnels · fkm-proxy</title></svelte:head>

<RequireScope scope="tunnels:read">
	<div class="mb-5 flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="text-xl font-semibold">Tunnels</h1>
			{#if tunnels}<p class="text-xs text-muted">
					{tunnels.length} total · {onlineCount} online
				</p>{/if}
		</div>
		{#if canCreate}
			<button class="btn btn-primary" onclick={() => (createOpen = true)}>New tunnel</button>
		{/if}
	</div>

	<div class="mb-4 flex flex-wrap gap-2">
		<input
			class="input max-w-xs"
			type="search"
			placeholder="Search name, domain, description"
			aria-label="Search tunnels"
			bind:value={query}
		/>
		<select class="input w-auto" aria-label="Filter by status" bind:value={status}>
			<option value="all">All</option>
			<option value="online">Online</option>
			<option value="offline">Offline</option>
		</select>
	</div>

	{#if error}<div class="mb-4"><ErrorBox message={error} retry={load} /></div>{/if}

	{#if !tunnels}
		{#if !error}<Spinner />{/if}
	{:else if tunnels.length === 0}
		<div class="card px-6 py-12 text-center">
			<p class="font-medium">No tunnels yet</p>
			{#if canCreate}
				<p class="mt-1 text-sm text-muted">Create one to get a connector token.</p>
				<button class="btn btn-primary mt-4" onclick={() => (createOpen = true)}>New tunnel</button>
			{/if}
		</div>
	{:else}
		<div class="card overflow-x-auto">
			<table class="table">
				<thead>
					<tr>
						<th>Name</th>
						<th>Status</th>
						<th>Domain</th>
						<th>Description</th>
						<th>Last connected</th>
						<th class="text-right">Now</th>
						<th class="text-right">In</th>
						<th class="text-right">Out</th>
						<th class="text-right">Requests</th>
						<th class="text-right"><span class="sr-only">Actions</span></th>
					</tr>
				</thead>
				<tbody>
					{#each filtered as t (t.name)}
						<tr>
							<td>
								<a
									class="font-medium text-accent hover:underline"
									href={resolve('/tunnels/[name]', { name: t.name })}
								>
									{t.name}
								</a>
							</td>
							<td><StatusBadge online={t.online} /></td>
							<td>
								<a
									class="font-mono text-xs hover:underline"
									href="https://{t.domain}"
									target="_blank"
									rel="noopener noreferrer"
								>
									{t.domain} ↗
								</a>
							</td>
							<td class="max-w-64 truncate text-muted" title={t.description}>
								{t.description || '—'}
							</td>
							<td class="whitespace-nowrap" title={datetime(t.last_connected_at)}>
								{t.online ? 'now' : relative(t.last_connected_at, clock.now)}
							</td>
							<td class="text-right text-xs whitespace-nowrap tabular-nums">
								{#if t.online}
									↓ {rate(t.rate.bytes_in)}<br />↑ {rate(t.rate.bytes_out)}
								{:else}
									<span class="text-muted">—</span>
								{/if}
							</td>
							<td class="text-right whitespace-nowrap tabular-nums">{bytes(t.totals.bytes_in)}</td>
							<td class="text-right whitespace-nowrap tabular-nums">{bytes(t.totals.bytes_out)}</td>
							<td class="text-right tabular-nums">{num(t.totals.requests)}</td>
							<td class="text-right whitespace-nowrap">
								<a class="btn btn-sm" href={resolve('/tunnels/[name]', { name: t.name })}>
									Details
								</a>
								{#if can('tunnels:write')}
									<button
										class="btn btn-sm"
										disabled={!t.online}
										onclick={() => ask('disconnect', t)}
									>
										Disconnect
									</button>
									<button class="btn btn-sm text-danger" onclick={() => ask('delete', t)}>
										Delete
									</button>
								{/if}
							</td>
						</tr>
					{:else}
						<tr>
							<td colspan="10" class="py-8 text-center text-muted">No tunnels match the filter.</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}
</RequireScope>

<CreateTunnelDialog bind:open={createOpen} oncreated={load} />

<Dialog
	bind:open={confirmOpen}
	title={pending?.kind === 'delete' ? 'Delete tunnel' : 'Disconnect connector'}
>
	{#if pending?.kind === 'delete'}
		<p class="text-sm">
			This deletes <strong>{pending.tunnel.name}</strong>, disconnects its connector and invalidates
			its token. Type the name to confirm.
		</p>
		<input
			class="input mt-3 font-mono"
			bind:value={confirmText}
			aria-label="Tunnel name"
			placeholder={pending.tunnel.name}
		/>
	{:else if pending}
		<p class="text-sm">
			Disconnect the connector of <strong>{pending.tunnel.name}</strong>? It may reconnect on its
			own.
		</p>
	{/if}
	{#if actionError}<p class="mt-3 text-sm text-danger" role="alert">{actionError}</p>{/if}
	{#snippet footer()}
		<button class="btn" onclick={() => (confirmOpen = false)}>Cancel</button>
		<button
			class="btn btn-danger"
			disabled={actionBusy || (pending?.kind === 'delete' && confirmText !== pending.tunnel.name)}
			onclick={runAction}
		>
			{pending?.kind === 'delete' ? 'Delete' : 'Disconnect'}
		</button>
	{/snippet}
</Dialog>
