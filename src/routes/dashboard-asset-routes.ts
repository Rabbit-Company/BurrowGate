import type { Web } from "@rabbit-company/web";
import {
	DASHBOARD_MODULES,
	STYLESHEETS,
	assetResponse,
	compressedAsset,
	dashboardAssetVersion,
	dashboardScript,
	stylesheetBundle,
	type CompressedAsset,
	type StylesheetName,
} from "../ui/assets.ts";

const STYLESHEET_CACHE: Record<StylesheetName, string> = {
	"burrowgate.css": "public, max-age=3600",
	"dashboard.css": "no-cache",
};
const SCRIPT_TYPE = "text/javascript; charset=utf-8";
const IMMUTABLE = "public, max-age=31536000, immutable";
const REVALIDATE = "no-cache";

const stylesheets = new Map<StylesheetName, CompressedAsset>();

async function stylesheetResponse(request: Request, name: StylesheetName): Promise<Response> {
	const bundle = await stylesheetBundle(name);
	let asset = stylesheets.get(name);
	if (!asset || asset.stamp !== bundle.stamp) {
		asset = compressedAsset(bundle.stamp, bundle.body);
		stylesheets.set(name, asset);
	}
	return assetResponse(request, asset, "text/css; charset=utf-8", STYLESHEET_CACHE[name]);
}

export function registerDashboardAssetRoutes(app: Web<any>): void {
	for (const name of Object.keys(STYLESHEETS) as StylesheetName[]) {
		app.get(`/_burrowgate/static/${name}`, (ctx) => stylesheetResponse(ctx.req, name));
	}
	for (const path of DASHBOARD_MODULES) {
		app.get(`/_burrowgate/static/${path}`, (ctx) => assetResponse(ctx.req, dashboardScript(path), SCRIPT_TYPE, REVALIDATE));
		app.get(`/_burrowgate/static/v/:version/${path}`, (ctx: any) =>
			assetResponse(ctx.req, dashboardScript(path), SCRIPT_TYPE, ctx.params.version === dashboardAssetVersion() ? IMMUTABLE : REVALIDATE),
		);
	}
}
