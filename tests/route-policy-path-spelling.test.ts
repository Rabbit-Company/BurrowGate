import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, test } from "bun:test";
import { config } from "../src/config.ts";
import { loadBalancer } from "../src/services/load-balancer-service.ts";
import { createOrigin } from "../src/services/origin-pool-service.ts";
import { applyRouteRateLimit, invalidateRouteRateLimiter } from "../src/services/rate-limit-service.ts";
import {
	createRoutePolicy,
	pathPatternMatches,
	policyPath,
	rateLimitPath,
	resolveRoutePolicy,
	type PathReading,
} from "../src/services/route-policy-service.ts";
import { createSite } from "../src/services/site-service.ts";

let staticRoot: string;
let previousStaticRoot: string;

beforeAll(async () => {
	staticRoot = await mkdtemp(join(tmpdir(), "burrowgate-route-spelling-"));
	previousStaticRoot = config.staticSites.rootDirectory;
	config.staticSites.rootDirectory = staticRoot;
	await mkdir(join(staticRoot, "docs"));
});

afterAll(async () => {
	config.staticSites.rootDirectory = previousStaticRoot;
	await rm(staticRoot, { recursive: true, force: true });
});

async function proxiedSite(defaultAccessMode: "bypass" | "challenge") {
	return (await createSite({ name: "Spelling", publicHost: `spelling-${crypto.randomUUID()}.test`, originUrl: "http://origin.test", defaultAccessMode })).site;
}

async function staticSite() {
	return (
		await createSite({ name: "Docs", publicHost: `docs-${crypto.randomUUID()}.test`, originType: "static", staticRoot: "docs", defaultAccessMode: "bypass" })
	).site;
}

describe("the path a route policy is matched against", () => {
	test("an ordinary path is left exactly as it is", () => {
		for (const path of ["/", "/private/report.txt", "/api/v1/users/42", "/assets/app.min.js", "/a/b/", "/caf\u00e9"]) expect(policyPath(path)).toBe(path);
	});

	test("escapes, repeated slashes and dot segments are resolved", () => {
		expect(policyPath("/%70rivate/report.txt")).toBe("/private/report.txt");
		expect(policyPath("/%50RIVATE/x")).toBe("/PRIVATE/x");
		expect(policyPath("//private///report.txt")).toBe("/private/report.txt");
		expect(policyPath("/public/%2e%2e/private/x")).toBe("/private/x");
		expect(policyPath("/a/./b/../c")).toBe("/a/c");
		expect(policyPath("/caf%C3%A9/menu")).toBe("/caf\u00e9/menu");
		expect(policyPath("//")).toBe("/");
		expect(policyPath("/a/b//")).toBe("/a/b/");
		expect(policyPath("/.well-known/acme-challenge/token")).toBe("/.well-known/acme-challenge/token");
	});

	test("a malformed escape is kept as text instead of failing the request", () => {
		expect(policyPath("/files/100%/x")).toBe("/files/100%/x");
		expect(policyPath("/%70rivate/%ff")).toBe("/private/%FF");
		expect(policyPath("/caf%C3%A9%ff%2e")).toBe("/caf\u00e9%FF.");
	});

	test("an encoded slash or backslash stays encoded for a proxied origin and separates for a static one", () => {
		expect(policyPath("/private%2freport.txt")).toBe("/private%2Freport.txt");
		expect(policyPath("/private%2freport.txt", true)).toBe("/private/report.txt");
		expect(policyPath("/public/..%2Fprivate/x")).toBe("/public/..%2Fprivate/x");
		expect(policyPath("/public/..%2Fprivate/x", true)).toBe("/private/x");
		expect(policyPath("/a%5Cb")).toBe("/a%5Cb");
		expect(policyPath("/group%2fproject/issues")).toBe("/group%2Fproject/issues");
	});
});

describe("route patterns", () => {
	test("a double star in the middle of a pattern crosses path segments", () => {
		expect(pathPatternMatches("/**/admin/**", "/x/y/admin/z")).toBe(true);
		expect(pathPatternMatches("/api/**/internal/**", "/api/v1/v2/internal/x")).toBe(true);
		expect(pathPatternMatches("/api/**/internal/**", "/api/v1/internal")).toBe(true);
		expect(pathPatternMatches("/api/**/internal/**", "/api/v1/public/x")).toBe(false);
		expect(pathPatternMatches("/api/*/internal/**", "/api/v1/v2/internal/x")).toBe(false);
	});

	test("a pattern written with escapes matches the same resource as one written without", () => {
		expect(pathPatternMatches("/my%20docs/**", policyPath("/my%20docs/a.txt"))).toBe(true);
		expect(pathPatternMatches("/my%20docs/**", policyPath("/my docs/a.txt"))).toBe(true);
		expect(pathPatternMatches("/caf%C3%A9/**", policyPath("/caf%c3%a9/menu"))).toBe(true);
		expect(pathPatternMatches("/a%3Fb", "/a?b")).toBe(true);
		expect(pathPatternMatches("/a%3Fb", "/b")).toBe(false);
	});
});

describe("route pattern matching", () => {
	test("a line break or other control character in the path does not fall outside a wildcard", () => {
		for (const path of [
			"/admin/secret\n",
			"/admin/secret;\n",
			"/admin/index.php/\r",
			"/admin/users/7\r\n",
			"/admin/x\u2028",
			"/admin/x\u2029y",
			"/admin/\u0000",
		]) {
			expect(pathPatternMatches("/admin/**", path), JSON.stringify(path)).toBe(true);
			expect(pathPatternMatches("/**", path), JSON.stringify(path)).toBe(true);
			expect(pathPatternMatches("/a/**x", `/a/b${path}x`), JSON.stringify(path)).toBe(true);
		}
		expect(pathPatternMatches("/admin/*", "/admin/secret\n")).toBe(true);
		expect(pathPatternMatches("/admin/*.php", "/admin/a\u2028b.php")).toBe(true);
		for (const path of ["/admin/secret%0a", "/admin/secret;%0A", "/admin/index.php/%0d", "/admin/x%E2%80%A8"]) {
			expect(pathPatternMatches("/admin/**", policyPath(path)), path).toBe(true);
		}
	});

	test("a pattern with many wildcards is matched in bounded time on a long hostile path", () => {
		const path = "/a".repeat(8_000);
		const started = performance.now();
		expect(pathPatternMatches("/**/a/**/a/**/b/**", path)).toBe(false);
		expect(pathPatternMatches("/**/a/**/a/**/a/**/b", path)).toBe(false);
		expect(pathPatternMatches("/**/a/**/a/**/b", path)).toBe(false);
		expect(pathPatternMatches("/**a*a*a*a*b", path)).toBe(false);
		expect(pathPatternMatches("/files/*-*-*-*.txt", `/files/${"-".repeat(15_000)}`)).toBe(false);
		expect(pathPatternMatches(`/${"**/a/".repeat(300)}**`, path)).toBe(true);
		expect(performance.now() - started).toBeLessThan(1_500);
	});

	test("an escaped star or control character in a pattern is literal text, not a wildcard", () => {
		expect(pathPatternMatches("/x%2A", "/x*")).toBe(true);
		expect(pathPatternMatches("/x%2A", "/xabc")).toBe(false);
		expect(pathPatternMatches("/x%00", "/xabc/def")).toBe(false);
		expect(pathPatternMatches("/x%01/y", "/xabc/y")).toBe(false);
		expect(pathPatternMatches("/x%00", "/x\u0000")).toBe(true);
	});

	test("agrees with a reference matcher on generated patterns and paths", () => {
		let seed = 0x5eed1234;
		const random = (limit: number) => {
			seed = (seed + 0x6d2b79f5) | 0;
			let value = Math.imul(seed ^ (seed >>> 15), 1 | seed);
			value = (value + Math.imul(value ^ (value >>> 7), 61 | value)) ^ value;
			return ((value ^ (value >>> 14)) >>> 0) % limit;
		};
		const pick = (items: readonly string[]) => items[random(items.length)]!;
		const patternParts = ["/", "/", "a", "b", "ab", "*", "*", "**", "**", "/**", ".", "-", "***"];
		const pathParts = ["/", "/", "a", "b", "ab", ".", "-", "\n", "x"];
		const reference = (pattern: string) => {
			const subtree = pattern.endsWith("/**");
			const body = (subtree ? pattern.slice(0, -3) : pattern)
				.split(/(\*+)/u)
				.map((chunk, index) => (index % 2 === 1 ? (chunk.length > 1 ? "[\\s\\S]*" : "[^/]*") : chunk.replace(/[.+?^${}()|[\]\\]/gu, "\\$&")))
				.join("");
			return new RegExp(`^${body}${subtree ? "(?:/[\\s\\S]*)?" : ""}$`, "u");
		};
		let matched = 0;
		for (let round = 0; round < 4_000; round += 1) {
			const pattern = `/${Array.from({ length: 1 + random(6) }, () => pick(patternParts)).join("")}`;
			const expected = reference(pattern);
			for (let sample = 0; sample < 12; sample += 1) {
				const path = `/${Array.from({ length: random(9) }, () => pick(pathParts)).join("")}`;
				const result = pathPatternMatches(pattern, path);
				if (result) matched += 1;
				expect(result, `${JSON.stringify(pattern)} against ${JSON.stringify(path)}`).toBe(expected.test(path));
			}
		}
		expect(matched).toBeGreaterThan(2_000);
	});

	test("the three readings of an encoded separator", () => {
		const readings: PathReading[] = [
			{ slash: false, backslash: "text", parameters: false },
			{ slash: true, backslash: "character", parameters: false },
			{ slash: true, backslash: "separator", parameters: false },
		];
		const matches = (pattern: string, path: string) => readings.map((reading) => pathPatternMatches(pattern, path, reading));
		expect(matches("/group%2Fproject/**", "/group%2Fproject/issues")).toEqual([true, false, false]);
		expect(matches("/group%2Fproject/**", "/group/project/issues")).toEqual([false, true, true]);
		expect(matches("/files/a%5Cb", "/files/a%5Cb")).toEqual([true, false, false]);
		expect(matches("/files/a%5Cb", "/files/a\\b")).toEqual([false, true, false]);
		expect(matches("/files/a%5Cb", "/files/a/b")).toEqual([false, false, true]);
		expect(matches("/files/a\\b", "/files/a/b")).toEqual([false, false, true]);
		expect(matches("/files/a\\b", "/files/a\\b")).toEqual([true, true, false]);
	});
});

describe("decoding of percent-escapes", () => {
	test("valid sequences of every length are decoded and anything else is kept as text", () => {
		expect(policyPath("/%41%c3%a9%e2%9c%93%f0%9f%98%80")).toBe("/A\u00e9\u2713\u{1f600}");
		expect(policyPath("/a%C0%AFb")).toBe("/a%C0%AFb");
		expect(policyPath("/a%ED%A0%80b")).toBe("/a%ED%A0%80b");
		expect(policyPath("/a%E2%9Cb")).toBe("/a%E2%9Cb");
		expect(policyPath("/a%F5%80%80%80b")).toBe("/a%F5%80%80%80b");
		expect(policyPath("/a%80%41%ffb")).toBe("/a%80A%FFb");
		expect(policyPath("/a%c3%a9%c3b")).toBe("/a\u00e9%C3b");
	});

	test("agrees with the platform decoder on every valid sequence", () => {
		let seed = 0x1234abcd;
		const random = (limit: number) => {
			seed = (Math.imul(seed, 1664525) + 1013904223) | 0;
			return (seed >>> 8) % limit;
		};
		const pools = [0x41, 0x7a, 0xe9, 0x416, 0x20ac, 0x2713, 0xffff, 0x10000, 0x1f600, 0x10ffff, 0x7f, 0x80, 0x7ff, 0x800];
		for (let round = 0; round < 3_000; round += 1) {
			const text = Array.from({ length: 1 + random(6) }, () => String.fromCodePoint(pools[random(pools.length)]!)).join("");
			const encoded = [...new TextEncoder().encode(text)].map((byte) => `%${byte.toString(16).padStart(2, "0")}`).join("");
			expect(policyPath(`/x${encoded}`), encoded).toBe(`/x${decodeURIComponent(encoded)}`);
		}
	});

	test("a long path of undecodable escapes is cheap to read", async () => {
		const site = await proxiedSite("bypass");
		await createRoutePolicy(site.id, { name: "Private", pathPattern: "/private/**", accessMode: "block", enabled: true });
		const hostile = `/%2f${"%ff".repeat(5_398)}`;
		const started = performance.now();
		for (let round = 0; round < 20; round += 1) await resolveRoutePolicy(site, "GET", hostile);
		expect((performance.now() - started) / 20).toBeLessThan(15);
	});
});

describe("a route policy cannot be stepped around by respelling the path", () => {
	const respellings = [
		"/%70rivate/report.txt",
		"/%70riv%61te/report.txt",
		"//private/report.txt",
		"/private//report.txt",
		"/./private/report.txt",
		"/x/%2e%2e/private/report.txt",
		"/priv%61te/report.txt",
		"/private/%72eport.txt",
	];

	test("a protected area on an otherwise open proxied site", async () => {
		const site = await proxiedSite("bypass");
		const protectedArea = await createRoutePolicy(site.id, { name: "Private", pathPattern: "/private/**", accessMode: "block", enabled: true });

		expect((await resolveRoutePolicy(site, "GET", "/private/report.txt")).policy?.id).toBe(protectedArea.id);
		for (const path of respellings) {
			const resolved = await resolveRoutePolicy(site, "GET", path);
			expect(resolved.policy?.id, path).toBe(protectedArea.id);
			expect(resolved.accessMode, path).toBe("block");
			expect(resolved.ambiguousPath, path).toBe(false);
		}
		expect((await resolveRoutePolicy(site, "GET", "/public/report.txt")).policy).toBeNull();
	});

	test("an encoded slash that would select a different policy is flagged instead of guessed at", async () => {
		const site = await proxiedSite("bypass");
		await createRoutePolicy(site.id, { name: "Private", pathPattern: "/private/**", accessMode: "block", enabled: true });

		for (const path of ["/private%2freport.txt", "/private%2Freport.txt", "/public/..%2fprivate/report.txt", "/x%2f..%2fprivate/x"]) {
			expect((await resolveRoutePolicy(site, "GET", path)).ambiguousPath, path).toBe(true);
		}
		for (const path of ["/public/group%2fproject", "/private/group%2Fproject/issues", "/search/a%5Cb"]) {
			expect((await resolveRoutePolicy(site, "GET", path)).ambiguousPath, path).toBe(false);
		}
	});

	test("an open area on an otherwise protected proxied site", async () => {
		const site = await proxiedSite("challenge");
		const openArea = await createRoutePolicy(site.id, { name: "Public", pathPattern: "/public/**", accessMode: "bypass", enabled: true });

		expect((await resolveRoutePolicy(site, "GET", "/public/logo.svg")).policy?.id).toBe(openArea.id);
		for (const path of ["/public/%2e%2e/private/x", "/public/../private/x", "//private/x"]) {
			const resolved = await resolveRoutePolicy(site, "GET", path);
			expect(resolved.policy, path).toBeNull();
			expect(resolved.accessMode, path).toBe("challenge");
		}
		expect((await resolveRoutePolicy(site, "GET", "/public/..%2fprivate/x")).ambiguousPath).toBe(true);
	});

	test("a policy written for an encoded slash or backslash still applies to the requests it names", async () => {
		const site = await proxiedSite("bypass");
		const project = await createRoutePolicy(site.id, { name: "Project", pathPattern: "/api/projects/group%2Fproject/**", accessMode: "block", enabled: true });
		const file = await createRoutePolicy(site.id, { name: "File", pathPattern: "/files/a%5Cb", accessMode: "block", enabled: true });

		for (const [path, expected] of [
			["/api/projects/group%2Fproject/issues", project.id],
			["/api/projects/group%2fproject", project.id],
			["/files/a%5Cb", file.id],
			["/files/a%5cb", file.id],
		] as const) {
			const resolved = await resolveRoutePolicy(site, "GET", path);
			expect(resolved.policy?.id, path).toBe(expected);
			expect(resolved.ambiguousPath, path).toBe(false);
		}
	});

	test("an encoded backslash that a Windows origin would read as a separator is flagged", async () => {
		const site = await proxiedSite("challenge");
		await createRoutePolicy(site.id, { name: "Public", pathPattern: "/public/**", accessMode: "bypass", enabled: true });

		for (const path of ["/public/..%5csecret", "/public/..%5C..%5Cadmin/x", "/public/a%5c..%5c..%5cadmin"]) {
			expect((await resolveRoutePolicy(site, "GET", path)).ambiguousPath, path).toBe(true);
		}
		for (const path of ["/public/a%5Cb", "/public/dir%5cfile.txt"]) {
			const resolved = await resolveRoutePolicy(site, "GET", path);
			expect(resolved.ambiguousPath, path).toBe(false);
			expect(resolved.accessMode, path).toBe("bypass");
		}
	});

	test("an escape that is not valid text cannot hide an encoded slash next to it", async () => {
		const site = await proxiedSite("bypass");
		await createRoutePolicy(site.id, { name: "Private", pathPattern: "/private/**", accessMode: "block", enabled: true });

		for (const path of ["/public/..%2f%ff/..%2f..%2fprivate/x", "/public%ff%2f..%2fprivate/x", "/x%2f%c3%2f..%2f..%2fprivate/x"]) {
			expect((await resolveRoutePolicy(site, "GET", path)).ambiguousPath, path).toBe(true);
		}
	});

	test("a line break in the path does not move a request out from under its policy", async () => {
		const site = await proxiedSite("bypass");
		const admin = await createRoutePolicy(site.id, { name: "Admin", pathPattern: "/admin/**", accessMode: "block", enabled: true });

		for (const path of ["/admin/secret%0a", "/admin/secret;%0a", "/admin/index.php/%0d", "/admin/users/7%0A", "/admin/x%E2%80%A8", "/admin/%00"]) {
			const resolved = await resolveRoutePolicy(site, "GET", path);
			expect(resolved.policy?.id, path).toBe(admin.id);
			expect(resolved.accessMode, path).toBe("block");
		}
	});

	test("a path parameter that some origins drop before routing is flagged when it changes the policy", async () => {
		const guarded = await proxiedSite("challenge");
		await createRoutePolicy(guarded.id, { name: "Public", pathPattern: "/public/**", accessMode: "bypass", enabled: true });
		for (const path of ["/public/..;/admin/secret", "/public/..;x=1/admin/secret", "/public/%2e%2e;/admin/secret"]) {
			expect((await resolveRoutePolicy(guarded, "GET", path)).ambiguousPath, path).toBe(true);
		}

		const open = await proxiedSite("bypass");
		await createRoutePolicy(open.id, { name: "Admin", pathPattern: "/admin/**", accessMode: "block", enabled: true });
		const login = await createRoutePolicy(open.id, { name: "App", pathPattern: "/app/**", accessMode: "bypass", enabled: true });
		for (const path of ["/admin;/secret", "/admin;x=y/secret", "/x;/../admin;jsessionid=1/users"]) {
			expect((await resolveRoutePolicy(open, "GET", path)).ambiguousPath, path).toBe(true);
		}
		for (const path of ["/app/page;jsessionid=ABC123", "/app/a;v=2/b;w=3", "/other/page;jsessionid=ABC123", "/app/report;final.pdf"]) {
			const resolved = await resolveRoutePolicy(open, "GET", path);
			expect(resolved.ambiguousPath, path).toBe(false);
			expect(resolved.policy?.id ?? null, path).toBe(path.startsWith("/app/") ? login.id : null);
		}
	});

	test("an origin that reads only the encoded backslash as a separator is covered", async () => {
		const site = await proxiedSite("challenge");
		await createRoutePolicy(site.id, { name: "Public", pathPattern: "/public/**", accessMode: "bypass", enabled: true });
		for (const path of ["/public/a%2fb%5c..%5c..%5cadmin/secret", "/public/a%2Fb%5C..%5C..%5Cadmin"]) {
			expect((await resolveRoutePolicy(site, "GET", path)).ambiguousPath, path).toBe(true);
		}
		expect((await resolveRoutePolicy(site, "GET", "/public/a%2fb%5cc")).ambiguousPath).toBe(false);
	});

	test("a static site that also has a proxied origin is matched the way the proxied origin reads the path", async () => {
		const site = await staticSite();
		const admin = await createRoutePolicy(site.id, { name: "Admin", pathPattern: "/admin/**", accessMode: "block", enabled: true });
		const hidden = "/admin/users/7%2f..%2f..%2f..%2fpublic";

		expect((await resolveRoutePolicy(site, "GET", hidden)).policy).toBeNull();

		await createOrigin(site.id, { name: "app", originUrl: "http://app.internal" });
		await loadBalancer.refreshSite(site.id);
		const resolved = await resolveRoutePolicy(site, "GET", hidden);
		expect(resolved.policy?.id).toBe(admin.id);
		expect(resolved.accessMode).toBe("block");
		expect((await resolveRoutePolicy(site, "GET", "/admin%2fusers")).ambiguousPath).toBe(true);
		expect((await resolveRoutePolicy(site, "GET", "/admin/users")).policy?.id).toBe(admin.id);
	});

	test("a site without route policies never treats a path as ambiguous", async () => {
		const site = await proxiedSite("bypass");
		for (const path of ["/group%2fproject/issues", "/a%5Cb", "/x/..%2fy", "/a;b=c/d", "/x/..;/y"]) {
			const resolved = await resolveRoutePolicy(site, "GET", path);
			expect(resolved.policy).toBeNull();
			expect(resolved.ambiguousPath, path).toBe(false);
		}
	});

	test("a static site matches the path the file server will open", async () => {
		const site = await staticSite();
		const protectedArea = await createRoutePolicy(site.id, { name: "Private", pathPattern: "/private/**", accessMode: "block", enabled: true });

		for (const path of [...respellings, "/private%2freport.txt", "/private%2Freport.txt", "/public/..%2fprivate/report.txt"]) {
			const resolved = await resolveRoutePolicy(site, "GET", path);
			expect(resolved.policy?.id, path).toBe(protectedArea.id);
			expect(resolved.ambiguousPath, path).toBe(false);
		}
		expect((await resolveRoutePolicy(site, "GET", "/public/report.txt")).policy).toBeNull();
	});
});

describe("the key a path-scoped rate limit counts under", () => {
	test("is the same for every spelling of a path", () => {
		for (const path of [
			"/api/v1/auth/login",
			"/api/v1%2fauth/login",
			"/api/v1/auth%2Flogin",
			"/api%2Fv1%2Fauth%2Flogin",
			"/api/v1/auth/login/",
			"/api//v1/auth/%6cogin",
			"/api%5Cv1/auth/login",
		]) {
			expect(rateLimitPath(path), path).toBe("/api/v1/auth/login");
		}
		for (const path of ["/api/v1/auth/login;jsessionid=1", "/api;x=1/v1/auth;y/login;z=2", "/api/v1/auth/login;a=1/"]) {
			expect(rateLimitPath(path), path).toBe("/api/v1/auth/login");
		}
		expect(rateLimitPath("/")).toBe("/");
		expect(rateLimitPath("//")).toBe("/");
		expect(rateLimitPath("/api/v1/auth/logout")).toBe("/api/v1/auth/logout");
	});
});

describe("a path-scoped rate limit", () => {
	test("counts every spelling of a path against the same allowance", async () => {
		const site = await proxiedSite("bypass");
		const limited = await createRoutePolicy(site.id, {
			name: "Login",
			pathPattern: "/login/**",
			accessMode: "bypass",
			rateLimitEnabled: true,
			rateLimitAlgorithm: "fixed-window",
			rateLimitWindowMs: 60_000,
			rateLimitMax: 2,
			rateLimitScope: "path",
			enabled: true,
		});
		const attempt = async (path: string) =>
			(await applyRouteRateLimit(limited, new Request(`https://${site.public_host}${path}`), "203.0.113.50", null)).limited;
		try {
			expect(await attempt("/login/submit")).toBe(false);
			expect(await attempt("/login/%73ubmit")).toBe(false);
			expect(await attempt("/login//submit")).toBe(true);
			expect(await attempt("/%6cogin/submit")).toBe(true);
			expect(await attempt("/login%2fsubmit")).toBe(true);
			expect(await attempt("/login%5Csubmit")).toBe(true);
			expect(await attempt("/login/submit/")).toBe(true);
			expect(await attempt("/login/other")).toBe(false);
		} finally {
			invalidateRouteRateLimiter(limited.id);
		}
	});
});
