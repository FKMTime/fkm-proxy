import type { Me, Range, Scope, ServerInfo } from './types';
import { RANGES } from './types';

/** Global auth problems: 401 → session expired overlay, 403 → banner. */
export const auth = $state<{ expired: boolean; forbidden: string | null }>({
	expired: false,
	forbidden: null
});

export const session = $state<{ me: Me | null; server: ServerInfo | null }>({
	me: null,
	server: null
});

/** Whether the signed-in identity holds a scope (false until /me has loaded). */
export function can(scope: Scope): boolean {
	return session.me?.scopes.includes(scope) ?? false;
}

const RANGE_KEY = 'fkm-panel.range';

function loadRange(): Range {
	try {
		const v = localStorage.getItem(RANGE_KEY);
		if (v && (RANGES as string[]).includes(v)) return v as Range;
	} catch {
		// storage unavailable
	}
	return '24h';
}

/** Selected stats range, shared by overview and tunnel detail, remembered in localStorage. */
export const prefs = $state<{ range: Range }>({ range: loadRange() });

export function setRange(r: Range) {
	prefs.range = r;
	try {
		localStorage.setItem(RANGE_KEY, r);
	} catch {
		// storage unavailable
	}
}
