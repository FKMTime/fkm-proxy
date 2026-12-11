<script lang="ts">
	import type { Snippet } from 'svelte';

	let {
		open = $bindable(false),
		title,
		children,
		footer,
		wide = false,
		onclose
	}: {
		open?: boolean;
		title: string;
		children: Snippet;
		footer?: Snippet;
		wide?: boolean;
		onclose?: () => void;
	} = $props();

	let dialog: HTMLDialogElement;

	$effect(() => {
		if (open && !dialog.open) dialog.showModal();
		else if (!open && dialog.open) dialog.close();
	});
</script>

<dialog
	bind:this={dialog}
	class="m-auto w-[calc(100%-2rem)] rounded-lg border border-border bg-surface p-0 text-fg shadow-xl {wide
		? 'max-w-2xl'
		: 'max-w-md'}"
	onclose={() => {
		open = false;
		onclose?.();
	}}
	onclick={(e) => {
		if (e.target === dialog) dialog.close();
	}}
>
	{#if open}
		<div class="flex items-center justify-between border-b border-border px-5 py-3">
			<h2 class="text-base font-semibold">{title}</h2>
			<button
				class="btn btn-ghost btn-sm text-muted"
				aria-label="Close"
				onclick={() => dialog.close()}
			>
				✕
			</button>
		</div>
		<div class="px-5 py-4">{@render children()}</div>
		{#if footer}
			<div class="flex justify-end gap-2 border-t border-border px-5 py-3">{@render footer()}</div>
		{/if}
	{/if}
</dialog>
