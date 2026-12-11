<script lang="ts">
	import { prefs, setRange } from '#lib/session.svelte.js';
	import { RANGES } from '#lib/types.js';
</script>

<div
	class="inline-flex rounded-md border border-border bg-surface p-0.5"
	role="group"
	aria-label="Time range"
>
	{#each RANGES as r (r)}
		<button
			type="button"
			class="rounded px-2.5 py-1 text-xs font-medium {prefs.range === r
				? 'bg-accent text-accent-fg'
				: 'text-muted hover:text-fg'}"
			aria-pressed={prefs.range === r}
			onclick={() => setRange(r)}
		>
			{r}
		</button>
	{/each}
</div>
