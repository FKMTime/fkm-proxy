// Post-build step: make build/index.html work under a strict CSP
// (script-src 'self'; style-src 'self'). SvelteKit writes its bootstrap as an
// inline <script>; move it into a hashed external file. The bootstrap reads
// document.currentScript, which also works for a classic external script.
// SvelteKit's route announcer is rendered from a template with a style="" attribute, which
// style-src 'self' blocks; strip it (src/app.css styles #svelte-announcer instead).
// Fails the build if any inline script, inline <style> or style="" attribute remains.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';

const dir = 'build';
const htmlPath = join(dir, 'index.html');
let html = readFileSync(htmlPath, 'utf8');

let count = 0;
html = html.replace(/<script>([\s\S]*?)<\/script>/g, (_, body) => {
	const code = body.trim() + '\n';
	const hash = createHash('sha256').update(code).digest('base64url').slice(0, 10);
	const file = `_app/immutable/boot.${hash}.js`;
	writeFileSync(join(dir, file), code);
	count++;
	return `<script src="/${file}"></script>`;
});

if (count !== 1) throw new Error(`expected exactly one inline bootstrap script, found ${count}`);
if (/<script(?![^>]*\bsrc=)[^>]*>/.test(html))
	throw new Error('inline <script> left in index.html');
if (/<style[\s>]/.test(html)) throw new Error('inline <style> in index.html');
if (/\sstyle=/.test(html)) throw new Error('style="" attribute in index.html');

writeFileSync(htmlPath, html);

const ANNOUNCER_STYLE =
	' style="position: absolute; left: 0; top: 0; clip: rect(0 0 0 0); clip-path: inset(50%); overflow: hidden; white-space: nowrap; width: 1px; height: 1px"';
let announcer = 0;
const jsFiles = readdirSync(join(dir, '_app'), { recursive: true, encoding: 'utf8' })
	.filter((f) => f.endsWith('.js'))
	.map((f) => join(dir, '_app', f));
for (const file of jsFiles) {
	let js = readFileSync(file, 'utf8');
	if (js.includes('id="svelte-announcer"') && js.includes(ANNOUNCER_STYLE)) {
		js = js.replace(ANNOUNCER_STYLE, '');
		writeFileSync(file, js);
		announcer++;
	}
	if (/\sstyle=\\?["']/.test(js)) throw new Error(`style="" attribute in a template in ${file}`);
}
if (announcer !== 1)
	throw new Error(`expected to strip the announcer style once, did ${announcer}x`);
console.log('csp-extract: moved bootstrap to an external script');
