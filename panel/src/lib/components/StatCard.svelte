<script lang="ts">
	let { label, value, sub }: { label: string; value: string; sub?: string } = $props();
</script>

<div class="card px-4 py-3">
	<div class="text-xs font-medium text-muted">{label}</div>
	<div class="mt-1 text-2xl font-semibold tabular-nums">{value}</div>
	{#if sub}<div class="mt-0.5 text-xs text-muted">{sub}</div>{/if}
</div>
