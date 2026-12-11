<script lang="ts">
	let { label = 'Loading…' }: { label?: string } = $props();
</script>

<div class="flex items-center gap-2 px-4 py-8 text-sm text-muted" role="status">
	<span
		class="size-4 animate-spin rounded-full border-2 border-border border-t-accent"
		aria-hidden="true"
	></span>
	{label}
</div>
