<script lang="ts">
	import CopyButton from './CopyButton.svelte';
	let { value, label }: { value: string; label?: string } = $props();
</script>

<div>
	{#if label}<span class="label">{label}</span>{/if}
	<div class="flex items-start gap-2">
		<code
			class="min-w-0 flex-1 rounded-md border border-border bg-surface-2 px-2.5 py-1.5 font-mono text-xs break-all select-all"
		>
			{value}
		</code>
		<CopyButton text={value} />
	</div>
</div>
