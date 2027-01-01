import { dashboardScriptImports, dashboardScriptUrl } from "./assets.ts";
import { tablerIcon, type IconName } from "./icons.ts";
import { updateCheckManager, type UpdateStatus } from "../services/update-check-service.ts";
import { APP_VERSION, escapeHtml, page } from "./layout.ts";

export type DashboardTabKey =
	"web-proxy" | "streams" | "host" | "notifications" | "firewall-sync" | "crowdsec" | "dns-providers" | "tunnels" | "cluster" | "migrations" | "logs";

interface NavigationItem {
	key: DashboardTabKey;
	href: string;
	label: string;
	icon: IconName;
}

interface NavigationGroup {
	label: string;
	items: NavigationItem[];
}

export interface DashboardPageOptions {
	active: DashboardTabKey;
	title: string;
	subtitle: string;
	subtitleId?: string;
	controls?: string;
	status?: boolean;
	accountTools?: boolean;
	content: string;
	module: string;
}

const NAVIGATION: NavigationGroup[] = [
	{
		label: "Traffic",
		items: [
			{ key: "web-proxy", href: "/_burrowgate/admin", label: "Web Proxy", icon: "world" },
			{ key: "streams", href: "/_burrowgate/admin/streams", label: "Streams", icon: "route" },
		],
	},
	{
		label: "Security",
		items: [
			{ key: "firewall-sync", href: "/_burrowgate/admin/firewall-sync", label: "Firewall Sync", icon: "wall" },
			{ key: "crowdsec", href: "/_burrowgate/admin/crowdsec", label: "CrowdSec", icon: "shield-check" },
		],
	},
	{
		label: "Infrastructure",
		items: [
			{ key: "host", href: "/_burrowgate/admin/host", label: "Host", icon: "server" },
			{ key: "dns-providers", href: "/_burrowgate/admin/dns-providers", label: "DNS Providers", icon: "link" },
			{ key: "tunnels", href: "/_burrowgate/admin/tunnels", label: "Tunnels", icon: "tunnel" },
			{ key: "cluster", href: "/_burrowgate/admin/cluster", label: "Cluster", icon: "sitemap" },
			{ key: "migrations", href: "/_burrowgate/admin/migrations", label: "Migrations", icon: "transfer" },
		],
	},
	{
		label: "Monitoring",
		items: [
			{ key: "logs", href: "/_burrowgate/admin/logs", label: "Logs", icon: "file-text" },
			{ key: "notifications", href: "/_burrowgate/admin/notifications", label: "Notifications", icon: "bell" },
		],
	},
];

const ACCOUNT_TOOL = { id: "openAccount", target: "account", label: "Account", icon: "user" } as const;

const ADMINISTRATOR_TOOLS: Array<{ id: string; target: string; label: string; icon: IconName }> = [
	{ id: "openUsers", target: "users", label: "Users", icon: "users" },
	{ id: "openSso", target: "sso", label: "Single sign-on", icon: "key" },
	{ id: "openAudit", target: "audit", label: "Audit log", icon: "history" },
];

const THEME_CHOICES = [
	{ value: "light", label: "Light" },
	{ value: "dark", label: "Dark" },
	{ value: "auto", label: "Auto" },
];

function pageLabel(active: DashboardTabKey): string {
	for (const group of NAVIGATION) {
		const item = group.items.find((candidate) => candidate.key === active);
		if (item) return item.label;
	}
	return "Dashboard";
}

function iconButton(id: string, label: string, icon: IconName): string {
	return `<button id="${id}" class="button secondary icon-button" type="button" aria-label="${escapeHtml(label)}" title="${escapeHtml(label)}">${tablerIcon(icon)}</button>`;
}

function sidebar(active: DashboardTabKey): string {
	const groups = NAVIGATION.map((group) => {
		const links = group.items
			.map(
				(item) =>
					`<a class="nav-link${item.key === active ? " active" : ""}" href="${item.href}"${item.key === active ? ' aria-current="page"' : ""}>${tablerIcon(item.icon)}<span>${escapeHtml(item.label)}</span></a>`,
			)
			.join("");
		return `<p class="nav-group">${escapeHtml(group.label)}</p>${links}`;
	}).join("");
	const themeButtons = THEME_CHOICES.map(
		(choice) => `<button type="button" data-theme-choice="${choice.value}" aria-pressed="false">${choice.label}</button>`,
	).join("");
	return `<aside class="sidebar" id="sidebar">
<a class="sidebar-brand" href="/_burrowgate/admin"><span class="mark"></span><span>BurrowGate</span></a>
<nav class="sidebar-nav" aria-label="Dashboard">${groups}</nav>
<div class="sidebar-foot"><div class="theme-switch" role="group" aria-label="Theme">${themeButtons}</div><div class="sidebar-meta"><span class="version-tag">v${escapeHtml(APP_VERSION)}</span>${versionStatus(updateCheckManager.get())}</div></div>
</aside>`;
}

const RELEASES_URL = "https://github.com/Rabbit-Company/BurrowGate/releases";

export function versionStatus(status: Pick<UpdateStatus, "latestVersion" | "updateAvailable">): string {
	if (status.updateAvailable && status.latestVersion) {
		return `<button type="button" class="version-status update" data-release-notes title="Show what changed in this release">${tablerIcon("circle-arrow-up")}<span>v${escapeHtml(status.latestVersion)} available</span></button>`;
	}
	if (status.latestVersion) {
		return `<button type="button" class="version-status current" data-release-notes title="Show the latest release notes">${tablerIcon("circle-check")}<span>Up to date</span></button>`;
	}
	return `<a class="version-status" href="${RELEASES_URL}" target="_blank" rel="noopener noreferrer">${tablerIcon("external-link")}<span>Releases</span></a>`;
}

function menuButton(id: string, label: string, icon: IconName, administratorOnly = false): string {
	return `<button id="${id}" class="menu-item${administratorOnly ? " hidden" : ""}" type="button" role="menuitem"${administratorOnly ? " data-administrator" : ""}>${tablerIcon(icon)}<span>${escapeHtml(label)}</span></button>`;
}

function menuLink(target: string, label: string, icon: IconName, administratorOnly = false): string {
	return `<a class="menu-item${administratorOnly ? " hidden" : ""}" href="/_burrowgate/admin#${target}" role="menuitem"${administratorOnly ? " data-administrator" : ""}>${tablerIcon(icon)}<span>${escapeHtml(label)}</span></a>`;
}

function userMenu(accountTools: boolean): string {
	const tool = (entry: { id: string; target: string; label: string; icon: IconName }, administratorOnly: boolean) =>
		accountTools ? menuButton(entry.id, entry.label, entry.icon, administratorOnly) : menuLink(entry.target, entry.label, entry.icon, administratorOnly);
	const tools = tool(ACCOUNT_TOOL, false) + ADMINISTRATOR_TOOLS.map((entry) => tool(entry, true)).join("");
	return `<details class="user-menu" id="userMenu"><summary class="button secondary icon-button" aria-label="Account menu" title="Account menu">${tablerIcon("user")}</summary><div class="menu" role="menu"><div class="menu-user" id="menuUser" hidden><strong></strong><span></span></div>${tools}<hr>${menuButton("logout", "Log out", "logout")}</div></details>`;
}

function topbar(options: DashboardPageOptions): string {
	const subtitleId = options.subtitleId ? ` id="${options.subtitleId}"` : "";
	const status = options.status ? `<span id="lastUpdated" class="refresh-status">Loaded on demand</span>` : "";
	return `<header class="topbar">
<button id="navToggle" class="button secondary icon-button nav-toggle" type="button" aria-label="Open navigation" aria-controls="sidebar" aria-expanded="false">${tablerIcon("menu")}</button>
<div class="topbar-title"><h1>${escapeHtml(pageLabel(options.active))}</h1><p${subtitleId}>${options.subtitle}</p></div>
<div class="dashboard-controls">${options.controls ?? ""}<div class="row dashboard-actions">${status}${iconButton("refreshDashboard", "Refresh", "refresh")}${userMenu(options.accountTools === true)}</div></div>
</header>`;
}

const SHELL_MODULES = ["ui/theme.js", "ui/shell.js"];
const CLASSIC_SCRIPTS = ["ui/help.js"];
const LATE_SCRIPTS = ["update-check.js"];

function scriptTags(pageModule: string): string {
	const modules = [...SHELL_MODULES, pageModule];
	const preloads = new Set(modules.flatMap((entry) => dashboardScriptImports(entry)));
	for (const entry of modules) preloads.delete(entry);
	const classic = (path: string) => `<script src="${dashboardScriptUrl(path)}"></script>`;
	return [
		...[...preloads].map((path) => `<link rel="modulepreload" href="${dashboardScriptUrl(path)}">`),
		...CLASSIC_SCRIPTS.map(classic),
		...modules.map((path) => `<script type="module" src="${dashboardScriptUrl(path)}"></script>`),
		...LATE_SCRIPTS.map(classic),
	].join("");
}

export function dashboardPage(options: DashboardPageOptions): string {
	return page(
		options.title,
		`<div class="app">
${sidebar(options.active)}
<button class="nav-backdrop" id="navBackdrop" type="button" aria-label="Close navigation" tabindex="-1"></button>
<div class="app-main">
${topbar(options)}
<main class="content">${options.content}</main>
</div>
</div>
${scriptTags(options.module)}`,
		"",
		"dashboard.css",
	);
}
