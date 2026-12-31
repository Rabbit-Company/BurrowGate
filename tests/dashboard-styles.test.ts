import { describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { readdirSync } from "node:fs";
import { join } from "node:path";
import { registerDashboardAssetRoutes } from "../src/routes/dashboard-asset-routes.ts";
import { DASHBOARD_MODULES, STYLESHEETS, stylesheetBundle, type StylesheetName } from "../src/ui/assets.ts";

const STYLES_DIRECTORY = "public/styles";
const THEME_INDEPENDENT = new Set(["sidebar-active-text"]);

function styleFiles(directory = STYLES_DIRECTORY): string[] {
	return readdirSync(directory, { withFileTypes: true }).flatMap((entry) =>
		entry.isDirectory() ? styleFiles(join(directory, entry.name)) : entry.name.endsWith(".css") ? [join(directory, entry.name)] : [],
	);
}

function declarations(block: string): Map<string, string> {
	return new Map([...block.matchAll(/--([\w-]+):\s*([^;]+);/g)].map((match) => [match[1]!, match[2]!.trim()]));
}

function ruleBody(source: string, selector: string): string {
	const start = source.indexOf(`${selector} {`);
	expect(start).toBeGreaterThanOrEqual(0);
	return source.slice(start, source.indexOf("\n}", start));
}

async function tokens() {
	const source = await Bun.file(join(STYLES_DIRECTORY, "tokens.css")).text();
	return { light: declarations(ruleBody(source, ":root")), dark: declarations(ruleBody(source, ':root[data-theme="dark"]')) };
}

function isColor(value: string): boolean {
	return /^(#|rgb|hsl|color-mix)/.test(value);
}

describe("design tokens", () => {
	test("the dark theme gives a value to every colour the light theme defines", async () => {
		const { light, dark } = await tokens();
		const missing = [...light].filter(([name, value]) => isColor(value) && !THEME_INDEPENDENT.has(name) && !dark.has(name)).map(([name]) => name);
		expect(missing).toEqual([]);
	});

	test("the dark theme defines nothing the light theme lacks", async () => {
		const { light, dark } = await tokens();
		expect([...dark.keys()].filter((name) => !light.has(name))).toEqual([]);
	});

	test("every custom property a stylesheet reads is defined in the stylesheets", async () => {
		const sources = await Promise.all(styleFiles().map(async (path) => ({ path, source: await Bun.file(path).text() })));
		const defined = new Set(sources.flatMap(({ source }) => [...source.matchAll(/(?:^|[\s{;])--([\w-]+)\s*:/g)].map((match) => match[1]!)));
		const unknown = sources.flatMap(({ path, source }) =>
			[...source.matchAll(/var\(--([\w-]+)/g)].filter((match) => !defined.has(match[1]!)).map((match) => `${path}: --${match[1]}`),
		);
		expect(unknown).toEqual([]);
	});

	test("colours are written as tokens outside the token file", async () => {
		const allowed = new Set(["#ffffff"]);
		const literals: string[] = [];
		for (const path of styleFiles()) {
			if (path.endsWith("tokens.css")) continue;
			const source = (await Bun.file(path).text()).replace(/url\("data:[^"]*"\)/g, "");
			for (const match of source.matchAll(/#[0-9a-fA-F]{3,8}\b/g)) {
				if (!allowed.has(match[0].toLowerCase())) literals.push(`${path}: ${match[0]}`);
			}
		}
		expect(literals).toEqual([]);
	});
});

describe("stylesheet bundles", () => {
	test("every part of every bundle exists and is used by exactly the files on disk", async () => {
		const listed = new Set(Object.values(STYLESHEETS).flat());
		for (const part of listed) expect(await Bun.file(join(STYLES_DIRECTORY, `${part}.css`)).exists()).toBe(true);
		const onDisk = styleFiles().map((path) => path.slice(STYLES_DIRECTORY.length + 1, -".css".length));
		expect(onDisk.filter((part) => !listed.has(part as never))).toEqual([]);
	});

	test("the visitor stylesheet stays small and carries no dashboard shell", async () => {
		const visitor = await stylesheetBundle("burrowgate.css");
		const dashboard = await stylesheetBundle("dashboard.css");
		expect(visitor.body).toContain(".auth-card");
		expect(visitor.body).not.toContain(".sidebar");
		expect(visitor.body.length).toBeLessThan(dashboard.body.length / 2);
		expect(dashboard.body).toContain(".sidebar");
	});

	test("a page without scripts still follows the system dark setting", async () => {
		const { dark } = await tokens();
		for (const name of Object.keys(STYLESHEETS) as StylesheetName[]) {
			const { body } = await stylesheetBundle(name);
			const fallback = body.slice(body.indexOf("@media (prefers-color-scheme: dark) {\n:root:not([data-theme]) {"));
			expect(fallback.startsWith("@media (prefers-color-scheme: dark)")).toBe(true);
			for (const [token, value] of dark) expect(fallback).toContain(`--${token}: ${value};`);
		}
	});

	test("stylesheets and modules are served, and an unchanged stylesheet answers 304", async () => {
		const app = new Web();
		registerDashboardAssetRoutes(app);
		for (const name of Object.keys(STYLESHEETS) as StylesheetName[]) {
			const first = await app.handle(new Request(`http://admin.test/_burrowgate/static/${name}?v=1`));
			expect(first.status).toBe(200);
			expect(first.headers.get("content-type")).toContain("text/css");
			const etag = first.headers.get("etag")!;
			const second = await app.handle(new Request(`http://admin.test/_burrowgate/static/${name}`, { headers: { "if-none-match": etag } }));
			expect(second.status).toBe(304);
		}
		for (const path of DASHBOARD_MODULES) {
			const response = await app.handle(new Request(`http://admin.test/_burrowgate/static/${path}`));
			expect(response.status).toBe(200);
			expect(response.headers.get("content-type")).toContain("text/javascript");
			expect((await response.text()).length).toBeGreaterThan(0);
		}
	});
});
