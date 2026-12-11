<script lang="ts">
	import type { Snippet } from 'svelte';
	import type { Scope } from '#lib/types.js';
	import { can, session } from '#lib/session.svelte.js';
	let { scope, children }: { scope: Scope; children: Snippet } = $props();
</script>

{#if can(scope)}
	{@render children()}
{:else if session.me}
	<div class="card px-6 py-12 text-center" role="alert">
		<p class="font-medium">Not allowed</p>
		<p class="mt-1 text-sm text-muted">
			This page needs the <code class="font-mono">{scope}</code> scope.
		</p>
	</div>
{/if}
