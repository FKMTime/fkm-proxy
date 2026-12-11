<script lang="ts">
	import Chart from './Chart.svelte';
	import type { Point } from '#lib/types.js';
	import { bytes, num } from '#lib/format.js';

	let {
		series,
		bucketSeconds,
		single = false
	}: { series: Point[]; bucketSeconds: number; single?: boolean } = $props();

	const per = $derived(
		bucketSeconds % 3600 === 0
			? `${bucketSeconds / 3600 === 1 ? '' : bucketSeconds / 3600}h`
			: `${bucketSeconds / 60} min`
	);

	const x = $derived(series.map((p) => new Date(p.t).getTime() / 1000));
</script>

<div class="grid gap-4 lg:grid-cols-2">
	<section class="card p-4 lg:col-span-2">
		<h3 class="mb-2 text-sm font-semibold">
			Traffic <span class="font-normal text-muted">· bytes per {per}</span>
		</h3>
		<Chart
			label="Bytes in and out over time"
			{x}
			format={(v) => bytes(v)}
			series={[
				{
					label: 'In (to connector)',
					colorVar: '--c-series-1',
					values: series.map((p) => p.bytes_in),
					fill: true
				},
				{
					label: 'Out (to visitors)',
					colorVar: '--c-series-2',
					values: series.map((p) => p.bytes_out)
				}
			]}
		/>
	</section>
	<section class="card p-4">
		<h3 class="mb-2 text-sm font-semibold">
			Requests <span class="font-normal text-muted">· per {per}</span>
		</h3>
		<Chart
			label="Requests over time"
			{x}
			height={180}
			format={(v) => num(Math.round(v))}
			series={[
				{
					label: 'Requests',
					colorVar: '--c-series-1',
					values: series.map((p) => p.requests),
					fill: true
				}
			]}
		/>
	</section>
	<section class="card p-4">
		<h3 class="mb-2 text-sm font-semibold">
			{single ? 'Connector online' : 'Connectors online'}
			<span class="font-normal text-muted">· max per {per}</span>
		</h3>
		<Chart
			label="Connectors online over time"
			{x}
			height={180}
			stepped
			format={(v) => (Number.isInteger(v) ? num(v) : '')}
			series={[
				{
					label: 'Online',
					colorVar: '--c-series-1',
					values: series.map((p) => p.connectors_online),
					fill: true
				}
			]}
		/>
	</section>
</div>
