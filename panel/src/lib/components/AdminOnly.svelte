<script lang="ts">
	import type { Snippet } from 'svelte';
	import { session } from '#lib/session.svelte.js';
	let { children }: { children: Snippet } = $props();
</script>

{#if session.me?.role === 'admin'}
	{@render children()}
{:else}
	<div class="card px-6 py-12 text-center" role="alert">
		<p class="font-medium">Admins only</p>
		<p class="mt-1 text-sm text-muted">Your role ({session.me?.role}) cannot view this page.</p>
	</div>
{/if}
