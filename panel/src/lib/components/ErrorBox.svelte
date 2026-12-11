<script lang="ts">
	let { message, retry }: { message: string; retry?: () => void } = $props();
</script>

<div
	class="flex items-center justify-between gap-3 rounded-lg border border-danger/40 bg-danger-soft px-4 py-3 text-sm"
	role="alert"
>
	<span>{message}</span>
	{#if retry}<button class="btn btn-sm" onclick={retry}>Retry</button>{/if}
</div>
