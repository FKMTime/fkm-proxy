<script lang="ts">
	let { online }: { online: boolean } = $props();
</script>

<span
	class="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs font-medium {online
		? 'bg-ok-soft text-ok'
		: 'bg-surface-2 text-muted'}"
>
	<span class="size-1.5 rounded-full {online ? 'bg-ok' : 'bg-muted'}"></span>
	{online ? 'Online' : 'Offline'}
</span>
