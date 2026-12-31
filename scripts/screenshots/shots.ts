import type { Capture, Page, Theme, Viewport } from "./browser.ts";
import type { Demo } from "./demo.ts";

export interface Shot {
	name: string;
	title: string;
	url: (demo: Demo) => string;
	capture: Capture;
	focus?: string;
	theme?: Theme;
	viewport?: Partial<Viewport>;
	signedOut?: boolean;
	ready?: string;
	prepare?: (page: Page, demo: Demo) => Promise<void>;
}

const TRAFFIC_ROW = "tr[data-event-id]";
const PHONE: Partial<Viewport> = { width: 390, height: 844, scale: 3, mobile: true };

function admin(page = "", tab = ""): (demo: Demo) => string {
	return (demo) => `${demo.baseUrl}/_burrowgate/admin${page}?from=${demo.range.from}&to=${demo.range.to}${tab ? `#${tab}` : ""}`;
}

function siteId(demo: Demo, key: string): string {
	return demo.sites.find((site) => site.key === key)!.record.id;
}

async function chooseSite(page: Page, demo: Demo, key: string): Promise<void> {
	await page.select("#siteSelector", siteId(demo, key));
	await page.settle(1_200);
}

async function chooseOption(page: Page, selector: string, label: string): Promise<void> {
	const value = await page.evaluate<string | null>(
		`(() => { const option = [...document.querySelector(${JSON.stringify(selector)}).options].find((entry) => entry.textContent.trim().startsWith(${JSON.stringify(label)})); return option ? option.value : null; })()`,
	);
	if (value === null) throw new Error(`${selector} has no option called ${label}`);
	await page.select(selector, value);
	await page.settle(900);
}

function webProxyTab(tab: string, site?: string): Pick<Shot, "url" | "ready" | "prepare"> {
	return {
		url: admin("", tab),
		ready: `#panel-${tab}:not(.hidden)`,
		prepare: site ? (page, demo) => chooseSite(page, demo, site) : undefined,
	};
}

export const SHOTS: readonly Shot[] = [
	{ name: "dashboard-overview", title: "Web Proxy overview", url: admin(), ready: TRAFFIC_ROW, capture: "viewport", viewport: { height: 1000 } },
	{ name: "traffic", title: "Traffic", url: admin(), ready: TRAFFIC_ROW, capture: "page", focus: ".chart-card" },
	{ name: "bandwidth", title: "Bandwidth", ...webProxyTab("bandwidth"), capture: "page", focus: ".chart-card" },
	{ name: "cache", title: "Cache", ...webProxyTab("cache"), capture: "page", focus: ".chart-card" },
	{ name: "managed-protection", title: "Managed protection", ...webProxyTab("protection"), capture: "page", focus: ".chart-card" },
	{ name: "sessions", title: "Sessions", ...webProxyTab("sessions"), capture: "page", focus: ".chart-card" },
	{ name: "network-policies", title: "Network rules", ...webProxyTab("rules", "shop"), capture: "page", focus: "#panel-rules" },
	{ name: "route-policies", title: "Route policies", ...webProxyTab("routes", "shop"), capture: "page", focus: "#panel-routes" },
	{ name: "access-lists", title: "Access lists", ...webProxyTab("access", "grafana"), capture: "page", focus: "#panel-access" },
	{ name: "sites", title: "Sites", ...webProxyTab("sites"), capture: "page", focus: "#panel-sites" },
	{
		name: "tls",
		title: "HTTPS and certificates",
		...webProxyTab("sites"),
		capture: "page",
		focus: ".site-editor-card",
		prepare: async (page, demo) => {
			await page.click(`[data-site-edit="${siteId(demo, "docs")}"]`);
			await page.settle(900);
			await page.click('[data-site-editor-tab="tls"]');
		},
	},
	{ name: "geoip-map", title: "GeoIP map", url: admin(), ready: TRAFFIC_ROW, capture: { selector: ".geo-card" } },
	{
		name: "challenge-page",
		title: "Challenge page",
		url: (demo) => demo.siteUrl("shop", "/products"),
		capture: "viewport",
		signedOut: true,
		viewport: { width: 1280, height: 800 },
		prepare: (page) => page.settle(2_400),
	},
	{
		name: "challenge-slider",
		title: "Slider challenge",
		url: (demo) => demo.siteUrl("app", "/dashboard"),
		capture: "viewport",
		signedOut: true,
		viewport: { width: 1280, height: 800 },
		prepare: (page) => page.settle(1_500),
	},
	{ name: "streams", title: "Streams", url: admin("/streams"), ready: "#streamsList [data-edit-stream]", capture: "page" },
	{
		name: "streams-traffic-log",
		title: "Stream traffic log",
		url: admin("/streams", "events"),
		ready: "#streamEvents tr",
		capture: "page",
		focus: "#panel-events",
	},
	{
		name: "streams-network-rules",
		title: "Stream network rules",
		url: admin("/streams", "rules"),
		ready: "#streamRules tr",
		capture: "page",
		focus: "#panel-rules",
	},
	{ name: "host", title: "Host", url: admin("/host"), capture: "page" },
	{ name: "firewall-sync", title: "Firewall Sync", url: admin("/firewall-sync"), capture: "page" },
	{ name: "crowdsec", title: "CrowdSec", url: admin("/crowdsec"), capture: "page" },
	{ name: "dns-providers", title: "DNS providers", url: admin("/dns-providers"), capture: "page" },
	{ name: "cluster", title: "Cluster", url: admin("/cluster"), capture: "page" },
	{
		name: "notifications",
		title: "Notifications",
		url: admin("/notifications"),
		capture: "page",
		prepare: async (page) => {
			await chooseOption(page, "#siteNotifSelector", "Public API");
			await chooseOption(page, "#streamNotifSelector", "PostgreSQL replica");
		},
	},
	{
		name: "dashboard-overview-light",
		title: "Web Proxy overview in the light theme",
		url: admin(),
		ready: TRAFFIC_ROW,
		capture: "viewport",
		theme: "light",
		viewport: { height: 1000 },
	},
	{ name: "mobile", title: "Phone layout", url: admin(), ready: TRAFFIC_ROW, capture: "viewport", viewport: PHONE },
	{
		name: "sign-in",
		title: "Sign in",
		url: (demo) => `${demo.baseUrl}/_burrowgate/admin/login`,
		capture: "viewport",
		signedOut: true,
		viewport: { width: 1280, height: 800 },
	},
	{
		name: "chart-latency",
		title: "Latency distribution",
		url: admin(),
		ready: TRAFFIC_ROW,
		capture: { selector: ".chart-card" },
		prepare: (page) => chooseOption(page, "#chartView", "Latency distribution"),
	},
];
