/** Refresh interval for live throughput numbers. */
export const LIVE_MS = 2500;

/**
 * Run `fn` every `ms` while the tab is visible (and once immediately when it becomes visible
 * again after being hidden). Call inside a component; cleans up on destroy.
 */
export function pollWhileVisible(fn: () => void, ms = 30_000) {
	$effect(() => {
		let timer: ReturnType<typeof setInterval> | undefined;
		const start = () => {
			stop();
			timer = setInterval(fn, ms);
		};
		const stop = () => {
			if (timer) clearInterval(timer);
			timer = undefined;
		};
		const onVis = () => {
			if (document.visibilityState === 'visible') {
				fn();
				start();
			} else stop();
		};
		if (document.visibilityState === 'visible') start();
		document.addEventListener('visibilitychange', onVis);
		return () => {
			stop();
			document.removeEventListener('visibilitychange', onVis);
		};
	});
}

/** Reactive "now" that ticks, for relative timestamps. */
export function useNow(ms = 30_000) {
	const s = $state({ now: Date.now() });
	$effect(() => {
		const t = setInterval(() => (s.now = Date.now()), ms);
		return () => clearInterval(t);
	});
	return s;
}
