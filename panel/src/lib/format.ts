const UNITS = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];

export function bytes(n: number, digits = 1): string {
	if (!Number.isFinite(n)) return '–';
	let i = 0;
	let v = Math.abs(n);
	while (v >= 1000 && i < UNITS.length - 1) {
		v /= 1000;
		i++;
	}
	const s = i === 0 ? String(Math.round(v)) : v.toFixed(v >= 100 ? 0 : digits);
	return (n < 0 ? '-' : '') + s + ' ' + UNITS[i];
}

/** Bytes per second, e.g. `1.2 MB/s`. */
export const rate = (n: number) => bytes(n) + '/s';

const nf = new Intl.NumberFormat('en');
const cf = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 });

export const num = (n: number) => nf.format(n);
export const compact = (n: number) => cf.format(n);

const rtf = new Intl.RelativeTimeFormat('en', { numeric: 'auto' });
const STEPS: [Intl.RelativeTimeFormatUnit, number][] = [
	['second', 60],
	['minute', 60],
	['hour', 24],
	['day', 30],
	['month', 12],
	['year', Infinity]
];

export function relative(iso: string | null | undefined, now = Date.now()): string {
	if (!iso) return 'never';
	let v = (new Date(iso).getTime() - now) / 1000;
	if (!Number.isFinite(v)) return '–';
	if (Math.abs(v) < 45) return 'just now';
	for (const [unit, size] of STEPS) {
		if (Math.abs(v) < size) return rtf.format(Math.round(v), unit);
		v /= size;
	}
	return '–';
}

const dtf = new Intl.DateTimeFormat('en-GB', {
	year: 'numeric',
	month: 'short',
	day: 'numeric',
	hour: '2-digit',
	minute: '2-digit'
});

export function datetime(iso: string | null | undefined): string {
	if (!iso) return '–';
	const d = new Date(iso);
	return Number.isNaN(d.getTime()) ? '–' : dtf.format(d);
}

export function duration(fromIso: string, now = Date.now()): string {
	let s = Math.max(0, Math.floor((now - new Date(fromIso).getTime()) / 1000));
	const d = Math.floor(s / 86400);
	s -= d * 86400;
	const h = Math.floor(s / 3600);
	s -= h * 3600;
	const m = Math.floor(s / 60);
	if (d) return `${d}d ${h}h`;
	if (h) return `${h}h ${m}m`;
	return `${m}m`;
}
