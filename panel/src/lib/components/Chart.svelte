<script lang="ts" module>
	export interface ChartSeries {
		label: string;
		/** CSS custom property holding the color, e.g. '--c-series-1' */
		colorVar: string;
		values: number[];
		fill?: boolean;
	}
</script>

<script lang="ts">
	import uPlot from 'uplot';

	let {
		x,
		series,
		format,
		stepped = false,
		height = 220,
		label
	}: {
		/** Unix seconds */
		x: number[];
		series: ChartSeries[];
		format: (v: number) => string;
		stepped?: boolean;
		height?: number;
		label: string;
	} = $props();

	let el: HTMLDivElement;
	let width = $state(0);
	let dark = $state(false);

	$effect(() => {
		const mq = window.matchMedia('(prefers-color-scheme: dark)');
		dark = mq.matches;
		const on = () => (dark = mq.matches);
		mq.addEventListener('change', on);
		return () => mq.removeEventListener('change', on);
	});

	function css(name: string) {
		return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
	}

	function withAlpha(hex: string, a: number) {
		const m = /^#([0-9a-f]{6})$/i.exec(hex);
		if (!m) return hex;
		const n = parseInt(m[1], 16);
		return `rgba(${n >> 16}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
	}

	function opts(w: number): uPlot.Options {
		const text = css('--c-muted');
		const grid = css('--c-grid');
		const font = '11px ui-sans-serif, system-ui, sans-serif';
		const axis = (): uPlot.Axis => ({
			stroke: text,
			font,
			grid: { stroke: grid, width: 1 },
			ticks: { show: false }
		});
		const yAxis = axis();
		yAxis.values = (_u, vals) => vals.map((v) => format(v));
		yAxis.size = 64;
		return {
			width: w,
			height,
			padding: [8, 8, 0, 0],
			cursor: { points: { size: 8 }, drag: { x: false, y: false } },
			legend: { live: true },
			scales: { x: { time: true }, y: { range: (_u, _min, max) => [0, max > 0 ? max * 1.1 : 1] } },
			axes: [axis(), yAxis],
			series: [
				{
					value: (_u, v) => (v == null ? '–' : new Date(v * 1000).toLocaleString('en-GB'))
				},
				...series.map((s): uPlot.Series => {
					const c = css(s.colorVar);
					return {
						label: s.label,
						stroke: c,
						width: 2,
						fill: s.fill ? withAlpha(c, dark ? 0.18 : 0.12) : undefined,
						points: { show: false },
						paths: stepped ? uPlot.paths.stepped!({ align: 1 }) : undefined,
						value: (_u, v) => (v == null ? '–' : format(v))
					};
				})
			]
		};
	}

	let plot: uPlot | undefined;
	let builtKey = '';

	$effect(() => {
		// (Re)build when the shape or theme changes; otherwise just push new data.
		const data: uPlot.AlignedData = [x, ...series.map((s) => s.values)];
		const key = `${dark}|${series.map((s) => s.label).join(',')}|${stepped}|${height}`;
		if (width <= 0) return;
		if (!plot || key !== builtKey) {
			plot?.destroy();
			plot = new uPlot(opts(width), data, el);
			builtKey = key;
		} else {
			plot.setData(data);
		}
	});

	$effect(() => {
		if (plot && width > 0 && plot.width !== width) plot.setSize({ width, height });
	});

	$effect(() => () => {
		plot?.destroy();
		plot = undefined;
	});
</script>

<div class="w-full min-w-0" bind:clientWidth={width} role="img" aria-label={label}>
	<div bind:this={el}></div>
</div>
