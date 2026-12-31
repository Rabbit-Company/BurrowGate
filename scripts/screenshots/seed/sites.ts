import { repository } from "../../../src/db/repository.ts";
import { createSite } from "../../../src/services/site-service.ts";
import type { SiteRecord } from "../../../src/types.ts";

export interface PathChoice {
	path: string;
	method?: string;
	weight: number;
	landing?: boolean;
}

export interface DemoSiteDefinition {
	key: string;
	name: string;
	host: string;
	origin: string;
	mode: "challenge" | "bypass";
	protection: "block" | "monitor";
	cache: boolean;
	share: number;
	members?: readonly string[];
	challenge?: readonly { provider: string; config: Record<string, unknown> }[];
	paths: readonly PathChoice[];
}

export interface DemoSite extends DemoSiteDefinition {
	record: SiteRecord;
	originId: string | null;
}

export const SITE_DEFINITIONS: readonly DemoSiteDefinition[] = [
	{
		key: "shop",
		name: "Storefront",
		host: "shop.example.com",
		origin: "http://10.0.10.21:3000",
		mode: "challenge",
		protection: "block",
		cache: true,
		share: 34,
		challenge: [{ provider: "pow-sha256", config: { difficulty: 44 } }],
		paths: [
			{ path: "/", weight: 14, landing: true },
			{ path: "/products", weight: 10, landing: true },
			{ path: "/products/trail-running-shoes", weight: 6, landing: true },
			{ path: "/products/merino-base-layer", weight: 5, landing: true },
			{ path: "/products/ultralight-tent-2p", weight: 4, landing: true },
			{ path: "/collections/winter", weight: 4, landing: true },
			{ path: "/search?q=waterproof+jacket", weight: 3 },
			{ path: "/cart", weight: 5 },
			{ path: "/api/cart", method: "POST", weight: 4 },
			{ path: "/checkout", weight: 3 },
			{ path: "/checkout/payment", method: "POST", weight: 2 },
			{ path: "/account/orders", weight: 2 },
			{ path: "/assets/app.3f9c2a.js", weight: 9 },
			{ path: "/assets/app.7d1e44.css", weight: 8 },
			{ path: "/images/products/1042.webp", weight: 7 },
			{ path: "/images/products/2210.webp", weight: 6 },
			{ path: "/images/hero-winter.avif", weight: 5 },
			{ path: "/favicon.ico", weight: 2 },
		],
	},
	{
		key: "app",
		name: "Customer portal",
		host: "app.example.com",
		origin: "http://10.0.10.22:8080",
		mode: "challenge",
		protection: "block",
		cache: true,
		share: 22,
		challenge: [{ provider: "slider", config: { trackWidth: 320, pieceSize: 44 } }],
		paths: [
			{ path: "/", weight: 6, landing: true },
			{ path: "/login", weight: 5, landing: true },
			{ path: "/dashboard", weight: 10 },
			{ path: "/projects", weight: 7 },
			{ path: "/projects/418/board", weight: 5 },
			{ path: "/projects/418/tasks", weight: 4 },
			{ path: "/settings/team", weight: 2 },
			{ path: "/api/session", weight: 8 },
			{ path: "/api/projects", weight: 8 },
			{ path: "/api/projects/418/tasks", method: "POST", weight: 3 },
			{ path: "/api/notifications", weight: 9 },
			{ path: "/assets/portal.b81f0c.js", weight: 6 },
			{ path: "/assets/portal.2ac913.css", weight: 5 },
		],
	},
	{
		key: "api",
		name: "Public API",
		host: "api.example.com",
		origin: "http://10.0.10.31:8000",
		mode: "bypass",
		protection: "monitor",
		cache: false,
		share: 24,
		paths: [
			{ path: "/v1/products", weight: 14 },
			{ path: "/v1/products/1042", weight: 8 },
			{ path: "/v1/orders", weight: 9 },
			{ path: "/v1/orders", method: "POST", weight: 5 },
			{ path: "/v1/orders/88213", weight: 6 },
			{ path: "/v1/customers/5120", weight: 4 },
			{ path: "/v1/inventory?sku=TR-1042", weight: 6 },
			{ path: "/v1/webhooks/stripe", method: "POST", weight: 3 },
			{ path: "/v1/auth/token", method: "POST", weight: 4 },
			{ path: "/health", weight: 5 },
		],
	},
	{
		key: "docs",
		name: "Documentation",
		host: "docs.example.com",
		origin: "http://10.0.10.40:8080",
		mode: "bypass",
		protection: "block",
		cache: true,
		share: 12,
		paths: [
			{ path: "/", weight: 8, landing: true },
			{ path: "/getting-started", weight: 9, landing: true },
			{ path: "/guides/authentication", weight: 6, landing: true },
			{ path: "/guides/webhooks", weight: 5, landing: true },
			{ path: "/reference/api", weight: 7, landing: true },
			{ path: "/reference/errors", weight: 3, landing: true },
			{ path: "/changelog", weight: 3, landing: true },
			{ path: "/search.json", weight: 4 },
			{ path: "/assets/docs.91c2e7.js", weight: 6 },
			{ path: "/assets/docs.44f0aa.css", weight: 6 },
		],
	},
	{
		key: "grafana",
		name: "Grafana",
		host: "grafana.example.com",
		origin: "http://10.0.20.5:3000",
		mode: "challenge",
		protection: "monitor",
		cache: false,
		share: 5,
		members: ["anna.kovac", "marco.rossi", "lena.fischer", "tom.becker", "sara.novak", "oncall"],
		paths: [
			{ path: "/d/edge-overview/edge-overview", weight: 8 },
			{ path: "/d/api-latency/api-latency", weight: 5 },
			{ path: "/api/ds/query", method: "POST", weight: 14 },
			{ path: "/api/dashboards/home", weight: 3 },
			{ path: "/api/annotations", weight: 4 },
			{ path: "/public/build/app.6c7a1f.js", weight: 3 },
		],
	},
	{
		key: "status",
		name: "Status page",
		host: "status.example.com",
		origin: "http://10.0.10.50:3001",
		mode: "bypass",
		protection: "block",
		cache: true,
		share: 3,
		paths: [
			{ path: "/", weight: 10, landing: true },
			{ path: "/api/status", weight: 12 },
			{ path: "/history", weight: 3 },
			{ path: "/incidents/2026-12-origin-latency", weight: 2, landing: true },
		],
	},
];

export async function seedSites(): Promise<DemoSite[]> {
	const sites: DemoSite[] = [];
	for (const definition of SITE_DEFINITIONS) {
		const { site } = await createSite({
			name: definition.name,
			publicHost: definition.host,
			originUrl: definition.origin,
			defaultAccessMode: definition.mode,
			...(definition.challenge ? { challengePolicy: definition.challenge } : {}),
			http: {
				cache: { mode: definition.cache ? "enabled" : "disabled" },
				protection: { mode: definition.protection },
			},
		});
		const [origin] = await repository.originsForSite(site.id);
		sites.push({ ...definition, record: site, originId: origin?.id ?? null });
	}
	return sites;
}
