<script lang="ts">
	import { resolve } from '$app/paths';
	import { api, errorMessage } from '#lib/api.js';
	import { can, prefs } from '#lib/session.svelte.js';
	import { LIVE_MS, pollWhileVisible } from '#lib/poll.svelte.js';
	import { bytes, num, rate } from '#lib/format.js';
	import type { OverviewStats, Rate } from '#lib/types.js';
	import RangeSwitch from '#lib/components/RangeSwitch.svelte';
	import StatCard from '#lib/components/StatCard.svelte';
	import TrafficCharts from '#lib/components/TrafficCharts.svelte';
	import Spinner from '#lib/components/Spinner.svelte';
	import ErrorBox from '#lib/components/ErrorBox.svelte';
	import RequireScope from '#lib/components/RequireScope.svelte';

	let stats = $state<OverviewStats | null>(null);
	let error = $state<string | null>(null);
	let seq = 0;

	async function load() {
		if (!can('stats:read')) return;
		const range = prefs.range;
		const my = ++seq;
		try {
			const s = await api.stats(range);
			if (my !== seq) return;
			stats = s;
			error = null;
		} catch (e) {
			if (my === seq) error = errorMessage(e);
		}
	}

	$effect(() => {
		void prefs.range;
		load();
	});
	pollWhileVisible(load);

	// Live throughput: /tunnels is cheap, /stats is not.
	let live = $state<Rate | null>(null);
	async function loadLive() {
		if (!can('tunnels:read')) return;
		try {
			const tunnels = await api.tunnels();
			live = tunnels.reduce(
				(sum, t) => ({
					bytes_in: sum.bytes_in + t.rate.bytes_in,
					bytes_out: sum.bytes_out + t.rate.bytes_out
				}),
				{ bytes_in: 0, bytes_out: 0 }
			);
		} catch {
			// The heavy refresh reports errors.
		}
	}
	pollWhileVisible(loadLive, LIVE_MS);
	const now = $derived(live ?? stats?.rate);
</script>

<svelte:head><title>Overview · fkm-proxy</title></svelte:head>

<RequireScope scope="stats:read">
	<div class="mb-5 flex items-center justify-between gap-3">
		<h1 class="text-xl font-semibold">Overview</h1>
		<RangeSwitch />
	</div>

	{#if error}<div class="mb-4"><ErrorBox message={error} retry={load} /></div>{/if}

	{#if !stats}
		{#if !error}<Spinner />{/if}
	{:else}
		<div class="mb-4 grid grid-cols-2 gap-4 lg:grid-cols-6">
			<StatCard
				label="Live"
				value="↓ {rate(now?.bytes_in ?? 0)}"
				sub="↑ {rate(now?.bytes_out ?? 0)}"
			/>
			<StatCard label="Tunnels" value={num(stats.tunnels_total)} />
			<StatCard
				label="Connectors online"
				value={num(stats.connectors_online)}
				sub="of {num(stats.tunnels_total)} tunnels"
			/>
			<StatCard
				label="Bytes in · {stats.range}"
				value={bytes(stats.totals.bytes_in)}
				sub="visitors → connector"
			/>
			<StatCard
				label="Bytes out · {stats.range}"
				value={bytes(stats.totals.bytes_out)}
				sub="connector → visitors"
			/>
			<StatCard label="Requests · {stats.range}" value={num(stats.totals.requests)} />
		</div>

		<TrafficCharts series={stats.series} bucketSeconds={stats.bucket_seconds} />

		<section class="card mt-4">
			<h2 class="border-b border-border px-4 py-3 text-sm font-semibold">
				Top tunnels · {stats.range}
			</h2>
			{#if stats.top_tunnels.length === 0}
				<p class="px-4 py-6 text-sm text-muted">No traffic in this range.</p>
			{:else}
				{@const max = Math.max(...stats.top_tunnels.map((t) => t.bytes_in + t.bytes_out), 1)}
				<div class="overflow-x-auto">
					<table class="table">
						<thead>
							<tr>
								<th>Tunnel</th>
								<th class="w-1/3">Share of traffic</th>
								<th class="text-right">In</th>
								<th class="text-right">Out</th>
								<th class="text-right">Requests</th>
							</tr>
						</thead>
						<tbody>
							{#each stats.top_tunnels as t (t.name)}
								<tr>
									<td>
										<a
											class="font-medium text-accent hover:underline"
											href={resolve('/tunnels/[name]', { name: t.name })}
										>
											{t.name}
										</a>
									</td>
									<td>
										<progress
											class="bar h-1.5 w-full"
											{max}
											value={t.bytes_in + t.bytes_out}
											aria-label="{t.name} traffic share"
										></progress>
									</td>
									<td class="text-right tabular-nums">{bytes(t.bytes_in)}</td>
									<td class="text-right tabular-nums">{bytes(t.bytes_out)}</td>
									<td class="text-right tabular-nums">{num(t.requests)}</td>
								</tr>
							{/each}
						</tbody>
					</table>
				</div>
			{/if}
		</section>
	{/if}
</RequireScope>

<style>
	/* A <progress> instead of a width style: no inline style attributes under the CSP. */
	.bar {
		appearance: none;
		border: 0;
		border-radius: 2px;
		background: var(--c-surface-2);
		overflow: hidden;
	}
	.bar::-webkit-progress-bar {
		background: var(--c-surface-2);
	}
	.bar::-webkit-progress-value {
		background: var(--c-series-1);
		border-radius: 2px;
	}
	.bar::-moz-progress-bar {
		background: var(--c-series-1);
		border-radius: 2px;
	}
</style>
