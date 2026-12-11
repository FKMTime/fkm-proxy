<script lang="ts">
	import { api, errorMessage } from '#lib/api.js';
	import { session } from '#lib/session.svelte.js';
	import { useNow } from '#lib/poll.svelte.js';
	import { datetime, relative } from '#lib/format.js';
	import type { ApiKey, Role } from '#lib/types.js';
	import AdminOnly from '#lib/components/AdminOnly.svelte';
	import Spinner from '#lib/components/Spinner.svelte';
	import ErrorBox from '#lib/components/ErrorBox.svelte';
	import Dialog from '#lib/components/Dialog.svelte';
	import Secret from '#lib/components/Secret.svelte';
	import OnceNotice from '#lib/components/OnceNotice.svelte';

	let keys = $state<ApiKey[] | null>(null);
	let error = $state<string | null>(null);
	const clock = useNow();

	async function load() {
		try {
			keys = await api.apiKeys();
			error = null;
		} catch (e) {
			error = errorMessage(e);
		}
	}
	if (session.me?.role === 'admin') load();

	// Create
	let createOpen = $state(false);
	let name = $state('');
	let role = $state<Role>('tunnels');
	let expires = $state('');
	let busy = $state(false);
	let createError = $state<string | null>(null);
	let created = $state<{ key: string; name: string } | null>(null);

	const panelOrigin = $derived(
		session.server ? `https://${session.server.panel_domain}` : location.origin
	);
	const curl = $derived(
		created
			? `curl -s ${panelOrigin}/api/v1/tunnels \\\n  -H "Authorization: Bearer ${created.key}"`
			: ''
	);

	function openCreate() {
		name = '';
		role = 'tunnels';
		expires = '';
		createError = null;
		created = null;
		createOpen = true;
	}

	async function create(e: SubmitEvent) {
		e.preventDefault();
		if (!name.trim()) return;
		busy = true;
		createError = null;
		try {
			// <input type="date"> gives a local date; expire at the end of that day (local time).
			const exp = expires ? new Date(`${expires}T23:59:59`).toISOString() : undefined;
			const r = await api.createApiKey(name.trim(), role, exp);
			created = { key: r.key, name: r.api_key.name };
			load();
		} catch (err) {
			createError = errorMessage(err);
		} finally {
			busy = false;
		}
	}

	const tomorrow = new Date(Date.now() + 86400_000).toISOString().slice(0, 10);

	// Revoke
	let revoking = $state<ApiKey | null>(null);
	let revokeOpen = $state(false);
	let revokeBusy = $state(false);
	let revokeError = $state<string | null>(null);

	async function revoke() {
		if (!revoking) return;
		revokeBusy = true;
		revokeError = null;
		try {
			await api.deleteApiKey(revoking.id);
			revokeOpen = false;
			load();
		} catch (e) {
			revokeError = errorMessage(e);
		} finally {
			revokeBusy = false;
		}
	}

	function expired(k: ApiKey) {
		return !!k.expires_at && new Date(k.expires_at).getTime() < clock.now;
	}
</script>

<svelte:head><title>API keys · fkm-proxy</title></svelte:head>

<AdminOnly>
	<div class="mb-5 flex flex-wrap items-center justify-between gap-3">
		<div>
			<h1 class="text-xl font-semibold">API keys</h1>
			<p class="text-xs text-muted">
				For scripts and services. Send as <code class="font-mono">Authorization: Bearer fkm_…</code>
			</p>
		</div>
		<button class="btn btn-primary" onclick={openCreate}>New API key</button>
	</div>

	{#if error}<div class="mb-4"><ErrorBox message={error} retry={load} /></div>{/if}

	{#if !keys}
		{#if !error}<Spinner />{/if}
	{:else if keys.length === 0}
		<div class="card px-6 py-12 text-center">
			<p class="font-medium">No API keys</p>
			<button class="btn btn-primary mt-4" onclick={openCreate}>New API key</button>
		</div>
	{:else}
		<div class="card overflow-x-auto">
			<table class="table">
				<thead>
					<tr>
						<th>Name</th>
						<th>Role</th>
						<th>Prefix</th>
						<th>Created</th>
						<th>Created by</th>
						<th>Last used</th>
						<th>Expires</th>
						<th><span class="sr-only">Actions</span></th>
					</tr>
				</thead>
				<tbody>
					{#each keys as k (k.id)}
						<tr>
							<td class="font-medium">{k.name}</td>
							<td>
								<span class="rounded bg-surface-2 px-1.5 py-0.5 text-xs font-medium">{k.role}</span>
							</td>
							<td class="font-mono text-xs">{k.prefix}…</td>
							<td class="whitespace-nowrap">{datetime(k.created_at)}</td>
							<td class="text-muted">{k.created_by}</td>
							<td class="whitespace-nowrap" title={datetime(k.last_used_at)}>
								{relative(k.last_used_at, clock.now)}
							</td>
							<td class="whitespace-nowrap">
								{#if !k.expires_at}<span class="text-muted">never</span>
								{:else if expired(k)}<span class="text-danger">
										expired {relative(k.expires_at, clock.now)}
									</span>
								{:else}<span title={datetime(k.expires_at)}>
										{relative(k.expires_at, clock.now)}
									</span>{/if}
							</td>
							<td class="text-right">
								<button
									class="btn btn-sm text-danger"
									onclick={() => {
										revoking = k;
										revokeError = null;
										revokeOpen = true;
									}}
								>
									Revoke
								</button>
							</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
	{/if}

	<Dialog
		bind:open={createOpen}
		title={created ? 'API key created' : 'New API key'}
		wide={!!created}
	>
		{#if created}
			<OnceNotice />
			<div class="space-y-3">
				<Secret label="Key for {created.name}" value={created.key} />
				<Secret label="Example" value={curl} />
			</div>
			<div class="mt-4 flex justify-end">
				<button class="btn" onclick={() => (createOpen = false)}>Done</button>
			</div>
		{:else}
			<form class="space-y-4" onsubmit={create}>
				<div>
					<label class="label" for="key-name">Name</label>
					<input
						id="key-name"
						class="input"
						bind:value={name}
						placeholder="e.g. fkmtime-backend"
						autocomplete="off"
						required
					/>
				</div>
				<fieldset>
					<legend class="label">Role</legend>
					<div class="grid grid-cols-2 gap-2">
						{#each [{ v: 'tunnels', d: 'Tunnels and stats' }, { v: 'admin', d: 'Everything, incl. keys and audit log' }] as const as r (r.v)}
							<label
								class="flex cursor-pointer flex-col rounded-md border px-3 py-2 text-sm {role ===
								r.v
									? 'border-accent bg-accent/5'
									: 'border-border'}"
							>
								<span class="flex items-center gap-2 font-medium">
									<input type="radio" name="role" value={r.v} bind:group={role} />
									{r.v}
								</span>
								<span class="text-xs text-muted">{r.d}</span>
							</label>
						{/each}
					</div>
				</fieldset>
				<div>
					<label class="label" for="key-exp">
						Expires <span class="font-normal">(optional, end of day)</span>
					</label>
					<input id="key-exp" class="input" type="date" min={tomorrow} bind:value={expires} />
				</div>
				{#if createError}<p class="text-sm text-danger" role="alert">{createError}</p>{/if}
				<div class="flex justify-end gap-2">
					<button type="button" class="btn" onclick={() => (createOpen = false)}>Cancel</button>
					<button type="submit" class="btn btn-primary" disabled={!name.trim() || busy}>
						{busy ? 'Creating…' : 'Create key'}
					</button>
				</div>
			</form>
		{/if}
	</Dialog>

	<Dialog bind:open={revokeOpen} title="Revoke API key">
		<p class="text-sm">
			Revoke <strong>{revoking?.name}</strong> (<span class="font-mono">{revoking?.prefix}…</span>)?
			Anything using it stops working immediately.
		</p>
		{#if revokeError}<p class="mt-3 text-sm text-danger" role="alert">{revokeError}</p>{/if}
		{#snippet footer()}
			<button class="btn" onclick={() => (revokeOpen = false)}>Cancel</button>
			<button class="btn btn-danger" disabled={revokeBusy} onclick={revoke}>Revoke</button>
		{/snippet}
	</Dialog>
</AdminOnly>
