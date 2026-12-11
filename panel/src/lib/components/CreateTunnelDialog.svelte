<script lang="ts">
	import { resolve } from '$app/paths';
	import { api, errorMessage } from '#lib/api.js';
	import { TUNNEL_NAME_RE } from '#lib/types.js';
	import { session } from '#lib/session.svelte.js';
	import Dialog from './Dialog.svelte';
	import ClientCommand from './ClientCommand.svelte';
	import OnceNotice from './OnceNotice.svelte';

	let { open = $bindable(false), oncreated }: { open?: boolean; oncreated: () => void } = $props();

	let name = $state('');
	let description = $state('');
	let busy = $state(false);
	let error = $state<string | null>(null);
	let created = $state<{ name: string; domain: string; token: string } | null>(null);

	const reserved = $derived(session.server?.panel_domain.split('.')[0]);
	const nameError = $derived.by(() => {
		if (!name) return null;
		if (name.length > 63) return 'At most 63 characters.';
		if (/[A-Z]/.test(name)) return 'Lowercase only.';
		if (!TUNNEL_NAME_RE.test(name))
			return 'Use a–z, 0–9 and hyphens; must start and end with a letter or digit.';
		if (name === reserved) return `“${name}” is reserved for the panel.`;
		return null;
	});

	function reset() {
		name = '';
		description = '';
		error = null;
		created = null;
		busy = false;
	}

	async function submit(e: SubmitEvent) {
		e.preventDefault();
		if (!name || nameError) return;
		busy = true;
		error = null;
		try {
			const r = await api.createTunnel(name, description.trim() || undefined);
			created = { name: r.tunnel.name, domain: r.tunnel.domain, token: r.token };
			oncreated();
		} catch (err) {
			error = errorMessage(err);
		} finally {
			busy = false;
		}
	}
</script>

<Dialog
	bind:open
	title={created ? 'Tunnel created' : 'New tunnel'}
	wide={!!created}
	onclose={reset}
>
	{#if created}
		<p class="mb-3 text-sm">
			<a
				class="font-medium text-accent hover:underline"
				href={resolve('/tunnels/[name]', { name: created.name })}
			>
				{created.name}
			</a>
			will be served at <span class="font-mono">{created.domain}</span>.
		</p>
		<OnceNotice />
		<ClientCommand token={created.token} />
		<div class="mt-4 flex justify-end">
			<button class="btn" onclick={() => (open = false)}>Done</button>
		</div>
	{:else}
		<form onsubmit={submit} class="space-y-4" novalidate>
			<div>
				<label class="label" for="tunnel-name">Name</label>
				<input
					id="tunnel-name"
					class="input font-mono"
					bind:value={name}
					autocomplete="off"
					spellcheck="false"
					maxlength="63"
					placeholder="e.g. wls"
					aria-invalid={!!nameError}
					aria-describedby="tunnel-name-help"
				/>
				<p id="tunnel-name-help" class="mt-1 text-xs {nameError ? 'text-danger' : 'text-muted'}">
					{#if nameError}{nameError}{:else if name}Will be served at <span class="font-mono">
							{name}.{session.server?.domain}
						</span>{:else}Subdomain label: lowercase letters, digits, hyphens.{/if}
				</p>
			</div>
			<div>
				<label class="label" for="tunnel-desc">
					Description <span class="font-normal">(optional)</span>
				</label>
				<input
					id="tunnel-desc"
					class="input"
					bind:value={description}
					placeholder="e.g. Warsaw competition"
				/>
			</div>
			{#if error}<p class="text-sm text-danger" role="alert">{error}</p>{/if}
			<div class="flex justify-end gap-2">
				<button type="button" class="btn" onclick={() => (open = false)}>Cancel</button>
				<button type="submit" class="btn btn-primary" disabled={!name || !!nameError || busy}>
					{busy ? 'Creating…' : 'Create tunnel'}
				</button>
			</div>
		</form>
	{/if}
</Dialog>
