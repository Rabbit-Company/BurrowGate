import { describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { existsSync, readFileSync } from "node:fs";
import { brotliDecompressSync, gunzipSync } from "node:zlib";
import { posix } from "node:path";
import { registerDashboardAssetRoutes } from "../src/routes/dashboard-asset-routes.ts";
import { adminPage } from "../src/ui/admin-page.ts";
import { DASHBOARD_MODULES, dashboardAssetVersion, dashboardScriptImports, dashboardScriptUrl } from "../src/ui/assets.ts";
import { hostPage } from "../src/ui/host-page.ts";
import { streamsAdminPage } from "../src/ui/streams-admin-page.ts";

const sources = new Map(DASHBOARD_MODULES.map((path) => [path, readFileSync(`public/${path}`, "utf8")]));
const SPLIT_PAGES = ["web-proxy", "streams"];
const IMPORT = /(?:^|\n)(?:import|export)\s*\{([^}]*)\}\s*from\s*"([^"]+)"/g;
const SIDE_EFFECT_IMPORT = /(?:^|\n)import\s*"([^"]+)"/g;

function exportedNames(source: string): Set<string> {
	const names = new Set<string>();
	for (const match of source.matchAll(/(?:^|\n)export\s+(?:async\s+)?(?:function|const|let|class)\s+([A-Za-z_$][\w$]*)/g)) names.add(match[1]!);
	for (const match of source.matchAll(/(?:^|\n)export\s*\{([^}]*)\}/g)) {
		for (const part of match[1]!.split(",")) {
			const name = part
				.trim()
				.split(/\s+as\s+/)
				.at(-1);
			if (name) names.add(name);
		}
	}
	return names;
}

function importsOf(path: string): Array<{ specifier: string; target: string; names: string[] }> {
	const source = sources.get(path)!;
	const found: Array<{ specifier: string; target: string; names: string[] }> = [];
	const resolve = (specifier: string) => posix.normalize(posix.join(posix.dirname(path), specifier));
	for (const match of source.matchAll(IMPORT)) {
		const names = match[1]!
			.split(",")
			.map((part) => part.trim().split(/\s+as\s+/)[0]!)
			.filter(Boolean);
		found.push({ specifier: match[2]!, target: resolve(match[2]!), names });
	}
	for (const match of source.matchAll(SIDE_EFFECT_IMPORT)) found.push({ specifier: match[1]!, target: resolve(match[1]!), names: [] });
	return found;
}

describe("dashboard modules", () => {
	test("the Web Proxy and Streams pages are split into feature modules of a manageable size", () => {
		for (const folder of SPLIT_PAGES) {
			const modules = DASHBOARD_MODULES.filter((path) => path.startsWith(`${folder}/`));
			expect(modules.length).toBeGreaterThan(20);
			for (const path of modules) expect({ path, lines: sources.get(path)!.split("\n").length > 700 }).toEqual({ path, lines: false });
		}
		expect(existsSync("public/admin.js")).toBe(false);
		expect(existsSync("public/streams-admin.js")).toBe(false);
	});

	test("modules import each other by relative path only, so a page never loads one module twice", () => {
		const absolute = DASHBOARD_MODULES.filter((path) =>
			importsOf(path).some((entry) => !entry.specifier.startsWith("./") && !entry.specifier.startsWith("../")),
		);
		expect(absolute).toEqual([]);
	});

	test("every import names a module that is served and a binding it exports", () => {
		const problems: string[] = [];
		for (const path of DASHBOARD_MODULES) {
			for (const entry of importsOf(path)) {
				const target = sources.get(entry.target);
				if (target === undefined) {
					problems.push(`${path} imports ${entry.specifier}, which is not served`);
					continue;
				}
				const exported = exportedNames(target);
				for (const name of entry.names) if (!exported.has(name)) problems.push(`${path} imports ${name}, which ${entry.target} does not export`);
			}
		}
		expect(problems).toEqual([]);
	});

	test("shared page state lives in one store and no module shadows it", () => {
		for (const folder of SPLIT_PAGES) {
			const store = sources.get(`${folder}/store.js`)!;
			expect(store.startsWith("export const store = {")).toBe(true);
			const shadowing = DASHBOARD_MODULES.filter((path) => path.startsWith(`${folder}/`) && path !== `${folder}/store.js`).filter((path) =>
				/\b(?:const|let|var)\s+store\b|\(\s*store\s*[,)]|,\s*store\s*[,)]/.test(sources.get(path)!),
			);
			expect(shadowing).toEqual([]);
		}
	});

	test("the page entry runs last, after every feature module is ready", () => {
		for (const folder of SPLIT_PAGES) {
			const entry = sources.get(`${folder}/main.js`)!;
			expect(/\n(?:void )?start\(\);$/.test(entry.trimEnd())).toBe(true);
			const starters = DASHBOARD_MODULES.filter((path) => path.startsWith(`${folder}/`) && /\n(?:void\s+)?start\(\);/.test(sources.get(path)!));
			expect(starters).toEqual([`${folder}/main.js`]);
		}
	});

	test("feature modules only declare and the page entry is the one that runs", () => {
		const problems: string[] = [];
		for (const folder of SPLIT_PAGES) {
			for (const path of DASHBOARD_MODULES.filter((entry) => entry.startsWith(`${folder}/`) && entry !== `${folder}/main.js`)) {
				const body = sources.get(path)!.replace(/(?:^|\n)import[^;]*;/g, "");
				const topLevel = body.split("\n").filter((line) => /^[A-Za-z_$(]/.test(line) && !/^(?:export |async |function |const |let |class )/.test(line));
				if (topLevel.length) problems.push(`${path} runs code when it is imported: ${topLevel[0]}`);
			}
		}
		expect(problems).toEqual([]);
	});
});

describe("dashboard script delivery", () => {
	const app = new Web();
	registerDashboardAssetRoutes(app);

	test("the current version of a script is cached for good and an older address is revalidated", async () => {
		const current = await app.handle(new Request(`http://admin.test${dashboardScriptUrl("ui/shell.js")}`));
		expect(current.status).toBe(200);
		expect(current.headers.get("cache-control")).toBe("public, max-age=31536000, immutable");
		const stale = await app.handle(new Request("http://admin.test/_burrowgate/static/v/older/ui/shell.js"));
		expect(stale.status).toBe(200);
		expect(stale.headers.get("cache-control")).toBe("no-cache");
		expect(await stale.text()).toBe(await current.text());
		const plain = await app.handle(new Request("http://admin.test/_burrowgate/static/ui/shell.js"));
		expect(plain.headers.get("cache-control")).toBe("no-cache");
	});

	test("scripts and stylesheets are compressed when the browser accepts it and stay byte-identical", async () => {
		for (const path of ["/_burrowgate/static/web-proxy/routes.js", "/_burrowgate/static/dashboard.css"]) {
			const plain = await app.handle(new Request(`http://admin.test${path}`));
			const expected = new Uint8Array(await plain.arrayBuffer());
			expect(plain.headers.get("content-encoding")).toBeNull();
			expect(plain.headers.get("vary")).toBe("Accept-Encoding");
			const brotli = await app.handle(new Request(`http://admin.test${path}`, { headers: { "accept-encoding": "gzip, deflate, br" } }));
			expect(brotli.headers.get("content-encoding")).toBe("br");
			const packed = new Uint8Array(await brotli.arrayBuffer());
			expect(packed.length).toBeLessThan(expected.length / 2);
			expect(new Uint8Array(brotliDecompressSync(packed))).toEqual(expected);
			const gzip = await app.handle(new Request(`http://admin.test${path}`, { headers: { "accept-encoding": "gzip" } }));
			expect(gzip.headers.get("content-encoding")).toBe("gzip");
			expect(new Uint8Array(gunzipSync(new Uint8Array(await gzip.arrayBuffer())))).toEqual(expected);
		}
	});

	test("each encoding has its own validator and an unchanged script answers 304 without a body", async () => {
		const path = "/_burrowgate/static/admin-shared.js";
		const plain = await app.handle(new Request(`http://admin.test${path}`));
		const brotli = await app.handle(new Request(`http://admin.test${path}`, { headers: { "accept-encoding": "br" } }));
		expect(plain.headers.get("etag")).not.toBe(brotli.headers.get("etag"));
		const repeat = await app.handle(
			new Request(`http://admin.test${path}`, { headers: { "accept-encoding": "br", "if-none-match": brotli.headers.get("etag")! } }),
		);
		expect(repeat.status).toBe(304);
		expect((await repeat.arrayBuffer()).byteLength).toBe(0);
		const mismatch = await app.handle(new Request(`http://admin.test${path}`, { headers: { "if-none-match": brotli.headers.get("etag")! } }));
		expect(mismatch.status).toBe(200);
	});

	test("pages load every script from the versioned address and preload what those scripts import", () => {
		const version = dashboardAssetVersion();
		for (const [render, entry] of [
			[adminPage, "web-proxy/main.js"],
			[streamsAdminPage, "streams/main.js"],
			[hostPage, "host-admin.js"],
		] as const) {
			const html = render();
			const loaded = [...html.matchAll(/<script[^>]*\ssrc="([^"]+)"/g)].map((match) => match[1]!);
			expect(loaded.length).toBeGreaterThan(3);
			for (const url of loaded) expect(url.startsWith(`/_burrowgate/static/v/${version}/`)).toBe(true);
			expect(loaded).toContain(dashboardScriptUrl(entry));
			const preloaded = new Set([...html.matchAll(/<link rel="modulepreload" href="([^"]+)"/g)].map((match) => match[1]!));
			for (const dependency of dashboardScriptImports(entry)) {
				expect(preloaded.has(dashboardScriptUrl(dependency)) || loaded.includes(dashboardScriptUrl(dependency))).toBe(true);
			}
		}
		expect(dashboardScriptImports("web-proxy/main.js").length).toBeGreaterThan(25);
		expect(dashboardScriptImports("streams/main.js").length).toBeGreaterThan(20);
	});
});
