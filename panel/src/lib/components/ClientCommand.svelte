<script lang="ts">
	import { session } from '#lib/session.svelte.js';
	import Secret from './Secret.svelte';

	let { token }: { token: string } = $props();
	const cmd = $derived(
		`fkm-proxy-client --token ${token} -p ${session.server?.domain ?? '<proxy host>'}:${session.server?.connector_port ?? 6969} -a 127.0.0.1:80`
	);
</script>

<div class="space-y-3">
	<Secret label="Connector token" value={token} />
	<Secret label="Client command (adjust -a to your local service)" value={cmd} />
</div>
