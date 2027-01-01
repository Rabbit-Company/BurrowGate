import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { adminPage, loginPage } from "../src/ui/admin-page.ts";
import { versionStatus } from "../src/ui/dashboard-shell.ts";
import { crowdSecPage } from "../src/ui/crowdsec-page.ts";
import { dnsProvidersPage } from "../src/ui/dns-providers-page.ts";
import { firewallSyncPage } from "../src/ui/firewall-sync-page.ts";
import { clusterPage } from "../src/ui/cluster-page.ts";
import { hostPage } from "../src/ui/host-page.ts";
import { logPage } from "../src/ui/log-page.ts";
import { notificationsPage } from "../src/ui/notifications-page.ts";
import { siteMigrationsPage } from "../src/ui/site-migrations-page.ts";
import { streamsAdminPage } from "../src/ui/streams-admin-page.ts";
import { tunnelsPage } from "../src/ui/tunnels-page.ts";

const PAGES: Array<{ name: string; href: string; render: () => string }> = [
	{ name: "Web Proxy", href: "/_burrowgate/admin", render: adminPage },
	{ name: "Streams", href: "/_burrowgate/admin/streams", render: streamsAdminPage },
	{ name: "Firewall Sync", href: "/_burrowgate/admin/firewall-sync", render: firewallSyncPage },
	{ name: "CrowdSec", href: "/_burrowgate/admin/crowdsec", render: crowdSecPage },
	{ name: "Host", href: "/_burrowgate/admin/host", render: hostPage },
	{ name: "DNS Providers", href: "/_burrowgate/admin/dns-providers", render: dnsProvidersPage },
	{ name: "Tunnels", href: "/_burrowgate/admin/tunnels", render: tunnelsPage },
	{ name: "Cluster", href: "/_burrowgate/admin/cluster", render: clusterPage },
	{ name: "Migrations", href: "/_burrowgate/admin/migrations", render: siteMigrationsPage },
	{ name: "Logs", href: "/_burrowgate/admin/logs", render: logPage },
	{ name: "Notifications", href: "/_burrowgate/admin/notifications", render: notificationsPage },
];

const FORBIDDEN_TEXT = [
	{ name: "em dash", pattern: /\u2014/ },
	{ name: "en dash", pattern: /\u2013/ },
	{ name: "ellipsis character", pattern: /\u2026/ },
	{ name: "middle dot", pattern: /\u00b7/ },
	{ name: "bullet", pattern: /\u2022/ },
];

function ids(html: string): string[] {
	return [...html.matchAll(/\sid="([^"$]+)"/g)].map((match) => match[1]!);
}

function sourceFiles(directory: string, extension: string): string[] {
	return readdirSync(directory, { withFileTypes: true }).flatMap((entry) =>
		entry.isDirectory() ? sourceFiles(join(directory, entry.name), extension) : entry.name.endsWith(extension) ? [join(directory, entry.name)] : [],
	);
}

function dashboardScripts(): string[] {
	return sourceFiles("public", ".js").filter(
		(file) => !file.startsWith(join("public", "challenges")) && file !== join("public", "ui", "confirm.js") && file !== join("public", "pow-worker.js"),
	);
}

describe("dashboard shell", () => {
	for (const page of PAGES) {
		test(`${page.name} uses the shared shell and marks itself in the navigation`, () => {
			const html = page.render();
			expect(html).toContain('<aside class="sidebar" id="sidebar">');
			expect(html).toContain('href="/_burrowgate/static/dashboard.css?v=');
			expect(html).toContain(`<h1>${page.name}</h1>`);
			const current = [...html.matchAll(/<a class="nav-link active" href="([^"]+)" aria-current="page">/g)].map((match) => match[1]);
			expect(current).toEqual([page.href]);
			expect(html.match(/<a class="nav-link/g)?.length).toBe(PAGES.length);
			for (const id of ["navToggle", "refreshDashboard", "logout"]) expect(ids(html).filter((candidate) => candidate === id).length).toBe(1);
		});

		test(`${page.name} has no duplicate element ids`, () => {
			const seen = new Map<string, number>();
			for (const id of ids(page.render())) seen.set(id, (seen.get(id) ?? 0) + 1);
			expect([...seen].filter(([, count]) => count > 1).map(([id]) => id)).toEqual([]);
		});
	}

	test("every page offers the same account menu", () => {
		const labels = PAGES.map((page) => {
			const html = page.render();
			const menu = html.slice(html.indexOf('<div class="menu" role="menu">'), html.indexOf("</details>"));
			return [...menu.matchAll(/class="menu-item[^"]*"[^>]*>.*?<span>([^<]+)<\/span>/g)].map((match) => match[1]);
		});
		for (const entry of labels) expect(entry).toEqual(["Account", "Users", "Single sign-on", "Audit log", "Log out"]);
	});

	test("administrator entries stay hidden until the role is known, on buttons and on links", () => {
		for (const page of PAGES) {
			const html = page.render();
			const menu = html.slice(html.indexOf('<div class="menu" role="menu">'), html.indexOf("</details>"));
			const restricted = [...menu.matchAll(/<(?:a|button)[^>]*data-administrator[^>]*>/g)].map((match) => match[0]);
			expect(restricted.length).toBe(3);
			for (const tag of restricted) expect(tag).toContain(" hidden");
			for (const link of menu.matchAll(/<a class="menu-item[^"]*" href="([^"]+)"/g))
				expect(link[1]).toMatch(/^\/_burrowgate\/admin#(account|users|sso|audit)$/);
		}
	});

	test("a sign-in error stays on the page and needs no script", () => {
		const html = loginPage("Invalid username or password.");
		const alert = html.slice(html.indexOf('<div class="auth-alert"'), html.indexOf("</div>", html.indexOf('<div class="auth-alert"')));
		expect(alert).toContain('role="alert"');
		expect(alert).toContain("Invalid username or password.");
		expect(html).not.toContain("setTimeout");
		expect(loginPage()).not.toContain("auth-alert");
	});

	test("the charting library is no longer a dependency", async () => {
		const manifest = await Bun.file("package.json").json();
		expect(Object.keys({ ...manifest.dependencies, ...manifest.devDependencies })).not.toContain("chart.js");
	});

	test("the sign-in page loads the small visitor stylesheet and sets the theme before first paint", () => {
		const html = loginPage();
		expect(html).toContain('href="/_burrowgate/static/burrowgate.css?v=');
		expect(html).not.toContain("dashboard.css");
		expect(html.indexOf("burrowgate-theme")).toBeLessThan(html.indexOf('rel="stylesheet"'));
	});
});

describe("interface text", () => {
	test("no page template or dashboard script contains typographic dashes, dots or bullets", async () => {
		const files = [...sourceFiles("src/ui", ".ts"), ...sourceFiles("public", ".js")];
		const found: string[] = [];
		for (const path of files) {
			const source = await Bun.file(path).text();
			for (const rule of FORBIDDEN_TEXT) if (rule.pattern.test(source)) found.push(`${path}: ${rule.name}`);
		}
		expect(found).toEqual([]);
	});
});

describe("tabbed pages", () => {
	for (const page of [PAGES[0]!, PAGES[1]!]) {
		test(`${page.name} puts the tab bar above the graphs and wraps the graphs so settings tabs can move them`, () => {
			const html = page.render();
			const tabs = html.indexOf('<nav class="tabs"');
			const analytics = html.indexOf('<div id="analytics" class="analytics">');
			const firstPanel = html.indexOf('class="tab-panel"');
			expect(tabs).toBeGreaterThan(-1);
			expect(analytics).toBeGreaterThan(tabs);
			expect(firstPanel).toBeGreaterThan(analytics);
			const names = [...html.matchAll(/class="tab[^"]*" data-tab="([a-z]+)"/g)].map((match) => match[1]!);
			expect(names.length).toBeGreaterThan(1);
			for (const name of names) expect(html).toContain(`id="panel-${name}"`);
		});
	}
});

describe("confirmation dialog", () => {
	test("no dashboard script falls back to the browser's own confirm box", async () => {
		const found: string[] = [];
		for (const name of dashboardScripts()) {
			const source = await Bun.file(name).text();
			if (/(?<![\w.])confirm\(/.test(source)) found.push(name);
			if (/(?<![\w.])(?:window\.)?(?:prompt|alert)\(/.test(source)) found.push(`${name} opens a browser prompt`);
			if (source.includes("confirmAction(") && !/from "(?:\.\.?\/)+(?:ui\/)?confirm\.js"/.test(source)) found.push(`${name} misses the import`);
		}
		expect(found).toEqual([]);
	});

	test("every prompt and secret dialog is awaited", async () => {
		const found: string[] = [];
		for (const name of dashboardScripts()) {
			const source = await Bun.file(name).text();
			for (const match of source.matchAll(/(.{0,7})(?:promptAction|revealSecret)\(/g)) {
				if (!match[1]!.endsWith("await ") && !match[1]!.endsWith("(await ")) found.push(`${name}: ${match[0]}`);
			}
		}
		expect(found).toEqual([]);
	});

	test("every confirmation is awaited", async () => {
		const found: string[] = [];
		for (const name of dashboardScripts()) {
			const source = await Bun.file(name).text();
			for (const match of source.matchAll(/(.{0,6})confirmAction\(/g)) {
				if (!match[1]!.endsWith("await ") && !match[1]!.includes("{ ")) found.push(`${name}: ${match[0]}`);
			}
		}
		expect(found).toEqual([]);
	});
});

describe("version row", () => {
	test("every page shows a status beside the version", () => {
		for (const render of [adminPage, hostPage, logPage]) {
			const html = render();
			expect(html).toMatch(/<div class="sidebar-meta"><span class="version-tag">v[\d.]+<\/span><(?:a|button)[^>]*class="version-status/);
		}
	});

	test("an available update is offered with its version and opens the release notes", () => {
		const html = versionStatus({ latestVersion: "9.9.9", updateAvailable: true });
		expect(html).toContain('class="version-status update"');
		expect(html).toContain("data-release-notes");
		expect(html).toContain("v9.9.9 available");
	});

	test("a current release is confirmed and still opens the release notes", () => {
		const html = versionStatus({ latestVersion: "1.0.0", updateAvailable: false });
		expect(html).toContain('class="version-status current"');
		expect(html).toContain("data-release-notes");
		expect(html).toContain("Up to date");
	});

	test("without a completed check the row links to the releases instead of claiming a state", () => {
		const html = versionStatus({ latestVersion: null, updateAvailable: false });
		expect(html).toContain('href="https://github.com/Rabbit-Company/BurrowGate/releases"');
		expect(html).toContain('rel="noopener noreferrer"');
		expect(html).not.toContain("Up to date");
		expect(html).not.toContain("data-release-notes");
	});

	test("the release version is escaped", () => {
		expect(versionStatus({ latestVersion: '1.0"><script>', updateAvailable: true })).not.toContain("<script>");
	});

	test("the release notes open on demand without a request on every page load", () => {
		const script = readFileSync("public/update-check.js", "utf8");
		const start = script.indexOf("function init()");
		const handler = script.indexOf('addEventListener("click"', start);
		expect(start).toBeGreaterThan(0);
		expect(handler).toBeGreaterThan(start);
		expect(script.slice(start, handler)).not.toContain("loadStatus(");
		expect(script.slice(handler)).toContain("loadStatus()");
	});
});
