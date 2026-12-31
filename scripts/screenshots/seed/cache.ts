import { siteHttpPolicyView } from "../../../src/services/http-policy-service.ts";
import { staticAssetCache } from "../../../src/services/static-cache-service.ts";
import type { Random } from "./random.ts";
import type { DemoSite } from "./sites.ts";

const CONTENT_TYPES: Record<string, string> = {
	css: "text/css",
	js: "text/javascript",
	webp: "image/webp",
	avif: "image/avif",
	ico: "image/x-icon",
};

function assetSize(random: Random, extension: string): number {
	if (extension === "js") return random.integer(38_000, 310_000);
	if (extension === "css") return random.integer(9_000, 64_000);
	if (extension === "ico") return random.integer(1_200, 4_800);
	return random.integer(24_000, 420_000);
}

export async function seedRuntimeCache(random: Random, sites: DemoSite[]): Promise<number> {
	let entries = 0;
	for (const site of sites) {
		const policy = siteHttpPolicyView(site.record).cache;
		if (policy.mode !== "enabled") continue;
		for (const choice of site.paths) {
			const extension = choice.path.split(".").pop() ?? "";
			const contentType = CONTENT_TYPES[extension];
			if (!contentType) continue;
			const request = () => new Request(`http://${site.host}${choice.path}`);
			const first = staticAssetCache.lookup(request(), site.record, null, policy);
			if (first.outcome !== "miss") continue;
			const origin = new Response(new Uint8Array(assetSize(random, extension)), {
				headers: { "content-type": contentType, "cache-control": "public, max-age=86400" },
			});
			await staticAssetCache.observeResponse(request(), origin, first, site.record, null, policy, site.originId).arrayBuffer();
			await staticAssetCache.waitForIdle();
			const hits = Math.round(choice.weight * random.between(22, 61));
			for (let index = 0; index < hits; index++) staticAssetCache.lookup(request(), site.record, null, policy);
			entries++;
		}
		const misses = random.integer(6, 28);
		for (let index = 0; index < misses; index++) {
			staticAssetCache.lookup(new Request(`http://${site.host}/assets/chunk-${random.id("c").slice(2, 8)}.js`), site.record, null, policy);
		}
		const bypasses = random.integer(9, 40);
		for (let index = 0; index < bypasses; index++) {
			staticAssetCache.lookup(
				new Request(`http://${site.host}${site.paths[0]!.path}`, { headers: { "cache-control": "no-cache" } }),
				site.record,
				null,
				policy,
			);
		}
	}
	return entries;
}
