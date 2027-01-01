import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, posix } from "node:path";
import { brotliCompressSync, gzipSync } from "node:zlib";

const STYLES_DIRECTORY = "public/styles";
const SCRIPTS_DIRECTORY = "public";
const FOUNDATION = ["tokens", "base", "controls", "surfaces"];
const DARK_THEME_SELECTOR = ':root[data-theme="dark"]';

export const STYLESHEETS = {
	"burrowgate.css": [...FOUNDATION, "auth"],
	"dashboard.css": [
		...FOUNDATION,
		"shell",
		"tables",
		"overlays",
		"pickers",
		"help",
		"forms",
		"lists",
		"charts",
		"geo",
		"pages/web-proxy",
		"pages/request-detail",
		"pages/streams",
		"pages/host",
		"pages/logs",
		"pages/notifications",
		"pages/firewall-sync",
		"pages/crowdsec",
		"pages/tunnels",
		"pages/cluster",
		"pages/migrations",
	],
} as const;

const SCRIPT_DIRECTORIES = ["ui", "charts", "web-proxy", "streams"];
const ROOT_SCRIPT = /^(?:[a-z-]+-admin|admin-shared|update-check|webauthn-client)\.js$/;
const VERSIONED_PREFIX = "/_burrowgate/static/v/";
const VERSION_RECHECK_MS = 1000;
const STATIC_IMPORT = /(?:^|\n)\s*(?:import|export)\s[^"';]*?from\s*"(\.{1,2}\/[^"]+)"|(?:^|\n)\s*import\s*"(\.{1,2}\/[^"]+)"/g;

function discoverDashboardModules(): string[] {
	const found = readdirSync(SCRIPTS_DIRECTORY).filter((name) => ROOT_SCRIPT.test(name));
	for (const directory of SCRIPT_DIRECTORIES) {
		for (const name of readdirSync(join(SCRIPTS_DIRECTORY, directory))) if (name.endsWith(".js")) found.push(`${directory}/${name}`);
	}
	return found.sort();
}

export const DASHBOARD_MODULES: readonly string[] = discoverDashboardModules();

export type StylesheetName = keyof typeof STYLESHEETS;

interface StylesheetBundle {
	stamp: number;
	body: string;
	etag: string;
}

const bundles = new Map<StylesheetName, StylesheetBundle>();

function systemDarkFallback(source: string): string {
	const start = source.indexOf(`${DARK_THEME_SELECTOR} {`);
	if (start < 0) return "";
	const declarations = source.slice(source.indexOf("{", start) + 1, source.indexOf("\n}", start));
	return `@media (prefers-color-scheme: dark) {\n:root:not([data-theme]) {${declarations}\n}\n}\n`;
}

export function stylesheetUrl(name: StylesheetName, version: string): string {
	return `/_burrowgate/static/${name}?v=${encodeURIComponent(version)}`;
}

export async function stylesheetBundle(name: StylesheetName): Promise<StylesheetBundle> {
	const files = STYLESHEETS[name].map((part) => Bun.file(join(STYLES_DIRECTORY, `${part}.css`)));
	const stamp = Math.max(...files.map((file) => file.lastModified));
	const cached = bundles.get(name);
	if (cached && cached.stamp === stamp) return cached;
	const parts = await Promise.all(files.map((file) => file.text()));
	const body = [...parts, systemDarkFallback(parts.join("\n"))].join("\n");
	const bundle = { stamp, body, etag: `"${Bun.hash(body).toString(36)}"` };
	bundles.set(name, bundle);
	return bundle;
}

export interface CompressedAsset {
	stamp: number;
	etag: string;
	body: Uint8Array;
	gzip: Uint8Array;
	brotli: Uint8Array;
}

export function compressedAsset(stamp: number, text: string): CompressedAsset {
	const body = new TextEncoder().encode(text);
	return { stamp, etag: Bun.hash(body).toString(36), body, gzip: gzipSync(body, { level: 9 }), brotli: brotliCompressSync(body) };
}

export function assetResponse(request: Request, asset: CompressedAsset, contentType: string, cacheControl: string): Response {
	const accepted = request.headers.get("accept-encoding") ?? "";
	const encoding = /\bbr\b/.test(accepted) ? "br" : /\bgzip\b/.test(accepted) ? "gzip" : null;
	const etag = `"${asset.etag}${encoding ? `-${encoding}` : ""}"`;
	const headers: Record<string, string> = { "content-type": contentType, "cache-control": cacheControl, etag, vary: "Accept-Encoding" };
	if (request.headers.get("if-none-match") === etag) return new Response(null, { status: 304, headers });
	if (encoding) headers["content-encoding"] = encoding;
	return new Response(encoding === "br" ? asset.brotli : encoding === "gzip" ? asset.gzip : asset.body, { headers });
}

const scripts = new Map<string, CompressedAsset>();
let assetVersion: { checked: number; value: string } | null = null;

export function dashboardScript(path: string): CompressedAsset {
	const file = join(SCRIPTS_DIRECTORY, path);
	const stamp = statSync(file).mtimeMs;
	const cached = scripts.get(path);
	if (cached && cached.stamp === stamp) return cached;
	const asset = compressedAsset(stamp, readFileSync(file, "utf8"));
	scripts.set(path, asset);
	return asset;
}

export function dashboardAssetVersion(): string {
	const now = Date.now();
	if (assetVersion && now - assetVersion.checked < VERSION_RECHECK_MS) return assetVersion.value;
	const stamps = DASHBOARD_MODULES.map((path) => {
		const stats = statSync(join(SCRIPTS_DIRECTORY, path));
		return `${path}:${stats.mtimeMs}:${stats.size}`;
	});
	assetVersion = { checked: now, value: Bun.hash(stamps.join("|")).toString(36) };
	return assetVersion.value;
}

export function dashboardScriptUrl(path: string): string {
	return `${VERSIONED_PREFIX}${dashboardAssetVersion()}/${path}`;
}

export function dashboardScriptImports(entry: string): string[] {
	const seen = new Set<string>([entry]);
	const queue = [entry];
	while (queue.length > 0) {
		const current = queue.shift()!;
		const source = new TextDecoder().decode(dashboardScript(current).body);
		for (const match of source.matchAll(STATIC_IMPORT)) {
			const target = posix.normalize(posix.join(posix.dirname(current), match[1] ?? match[2]!));
			if (seen.has(target) || !DASHBOARD_MODULES.includes(target)) continue;
			seen.add(target);
			queue.push(target);
		}
	}
	seen.delete(entry);
	return [...seen];
}
