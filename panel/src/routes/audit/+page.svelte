<script lang="ts">
	import { resolve } from '$app/paths';
	import { api, errorMessage } from '#lib/api.js';
	import { can } from '#lib/session.svelte.js';
	import { datetime } from '#lib/format.js';
	import type { AuditEntry } from '#lib/types.js';
	import RequireScope from '#lib/components/RequireScope.svelte';
	import Spinner from '#lib/components/Spinner.svelte';
	import ErrorBox from '#lib/components/ErrorBox.svelte';

	const PAGE = 50;

	let entries = $state<AuditEntry[] | null>(null);
	let error = $state<string | null>(null);
	let loading = $state(false);
	let done = $state(false);

	async function load(more = false) {
		loading = true;
		error = null;
		try {
			const before = more && entries?.length ? entries[entries.length - 1].id : undefined;
			const page = await api.auditLog(before, PAGE);
			entries = more && entries ? [...entries, ...page] : page;
			done = page.length < PAGE;
		} catch (e) {
			error = errorMessage(e);
		} finally {
			loading = false;
		}
	}
	if (can('audit:read')) load();

	function tone(action: string) {
		if (action.endsWith('.delete')) return 'text-danger';
		if (action.endsWith('.create')) return 'text-ok';
		return '';
	}
</script>

<svelte:head><title>Audit log · fkm-proxy</title></svelte:head>

<RequireScope scope="audit:read">
	<div class="mb-5 flex items-center justify-between gap-3">
		<h1 class="text-xl font-semibold">Audit log</h1>
		<button class="btn btn-sm" disabled={loading} onclick={() => load()}>Refresh</button>
	</div>

	{#if error && !entries}
		<ErrorBox message={error} retry={() => load()} />
	{:else if !entries}
		<Spinner />
	{:else if entries.length === 0}
		<div class="card px-6 py-12 text-center text-muted">No entries yet.</div>
	{:else}
		<div class="card overflow-x-auto">
			<table class="table">
				<thead>
					<tr><th>Time</th><th>Actor</th><th>Action</th><th>Target</th><th>IP</th></tr>
				</thead>
				<tbody>
					{#each entries as e (e.id)}
						<tr>
							<td class="whitespace-nowrap tabular-nums">{datetime(e.at)}</td>
							<td>{e.actor}</td>
							<td class="font-mono text-xs {tone(e.action)}">{e.action}</td>
							<td>
								{#if e.action.startsWith('tunnel.') && e.action !== 'tunnel.delete'}
									<a
										class="text-accent hover:underline"
										href={resolve('/tunnels/[name]', { name: e.target })}
									>
										{e.target}
									</a>
								{:else}{e.target}{/if}
							</td>
							<td class="font-mono text-xs text-muted">{e.ip}</td>
						</tr>
					{/each}
				</tbody>
			</table>
		</div>
		{#if error}<div class="mt-4"><ErrorBox message={error} retry={() => load(true)} /></div>{/if}
		<div class="mt-4 flex justify-center">
			{#if !done}
				<button class="btn" disabled={loading} onclick={() => load(true)}>
					{loading ? 'Loading…' : 'Load older'}
				</button>
			{:else}
				<p class="text-xs text-muted">End of log.</p>
			{/if}
		</div>
	{/if}
</RequireScope>
