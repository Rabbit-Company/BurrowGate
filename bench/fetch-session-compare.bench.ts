/**
 * Compare the proxy's current fetch call with a long-lived Bun.FetchSession.
 * Run with: bun bench/fetch-session-compare.bench.ts
 * For the mTLS cases only: bun bench/fetch-session-compare.bench.ts --mtls-only
 * The local origin and client share a process, so compare ratios, not absolute
 * production throughput. Each request drains its body before it counts.
 */
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { gzipSync } from "node:zlib";
import { config } from "../src/config.ts";
import { encryptSecret } from "../src/services/secret-encryption-service.ts";
import { originMtlsFetchOptions } from "../src/services/origin-mtls-service.ts";
import type { SiteOriginRecord } from "../src/types.ts";

const SMALL = new Uint8Array(1_024).fill(65);
const LARGE = new Uint8Array(1_048_576).fill(66);
const COMPRESSED = gzipSync(SMALL);
const DURATION_MS = 600;
const ROUNDS = 6;

type Mode = "fetch" | "session";
type Trial = { mode: Mode; requests: number; seconds: number; rate: number };

let requestId = 0;

function median(values: number[]): number {
	const ordered = [...values].sort((a, b) => a - b);
	return (ordered[(ordered.length - 1) >> 1]! + ordered[ordered.length >> 1]!) / 2;
}

async function drain(response: Response, expectedBytes: number): Promise<void> {
	if (response.status !== 200) throw new Error(`Unexpected status ${response.status}`);
	const reader = response.body!.getReader();
	let bytes = 0;
	for (;;) {
		const { done, value } = await reader.read();
		if (done) break;
		bytes += value.byteLength;
	}
	if (bytes !== expectedBytes) throw new Error(`Expected ${expectedBytes} bytes, got ${bytes}`);
}

async function trial(
	mode: Mode,
	url: string,
	concurrency: number,
	expectedBytes: number,
	session: Bun.FetchSession,
	tls?: BunFetchRequestInit["tls"],
	freshTls = false,
	makeTls?: () => Promise<BunFetchRequestInit["tls"]>,
): Promise<Trial> {
	const perform = async () => {
		let requestTls: BunFetchRequestInit["tls"];
		if (mode === "fetch") requestTls = makeTls ? await makeTls() : tls && freshTls ? { ...tls } : tls;
		const options: BunFetchRequestInit = {
			headers: { "accept-encoding": "identity", "x-burrowgate-request-id": String(++requestId), "x-bench-mode": mode },
			redirect: "manual",
			decompress: false,
			proxy: false,
			...(requestTls ? { tls: requestTls } : {}),
		};
		const response = mode === "fetch" ? await fetch(url, options) : await session.fetch(url, options);
		await drain(response, expectedBytes);
	};
	for (let i = 0; i < 32; i++) await perform();
	const start = performance.now();
	let requests = 0;
	do {
		await Promise.all(Array.from({ length: concurrency }, perform));
		requests += concurrency;
	} while (performance.now() - start < DURATION_MS);
	const seconds = (performance.now() - start) / 1_000;
	return { mode, requests, seconds, rate: requests / seconds };
}

async function compare(
	name: string,
	url: string,
	concurrency: number,
	expectedBytes: number,
	session: Bun.FetchSession,
	tls?: BunFetchRequestInit["tls"],
	freshTls = false,
	makeTls?: () => Promise<BunFetchRequestInit["tls"]>,
): Promise<void> {
	const pairs: { fetch: Trial; session: Trial }[] = [];
	for (let i = 0; i < ROUNDS; i++) {
		const order: Mode[] = i % 2 ? ["session", "fetch"] : ["fetch", "session"];
		const trials: Trial[] = [];
		for (const mode of order) trials.push(await trial(mode, url, concurrency, expectedBytes, session, tls, freshTls, makeTls));
		pairs.push({ fetch: trials.find((entry) => entry.mode === "fetch")!, session: trials.find((entry) => entry.mode === "session")! });
	}
	const fetchRate = median(pairs.map((pair) => pair.fetch.rate));
	const sessionRate = median(pairs.map((pair) => pair.session.rate));
	const ratios = pairs.map((pair) => pair.session.rate / pair.fetch.rate);
	const factor = expectedBytes === LARGE.length ? expectedBytes / 1_048_576 : 1;
	console.log(
		JSON.stringify({
			name,
			unit: expectedBytes === LARGE.length ? "MiB/s" : "req/s",
			fetch: fetchRate * factor,
			session: sessionRate * factor,
			medianSessionToFetch: median(ratios),
			pairRatios: ratios,
		}),
	);
}

async function main(): Promise<void> {
	const directory = await mkdtemp(join(tmpdir(), "burrowgate-fetch-session-"));
	let httpServer: ReturnType<typeof Bun.serve> | undefined;
	let httpsServer: ReturnType<typeof Bun.serve> | undefined;
	let mtlsServer: ReturnType<typeof Bun.serve> | undefined;
	let httpSession: Bun.FetchSession | undefined;
	let httpsSession: Bun.FetchSession | undefined;
	let mtlsSession: Bun.FetchSession | undefined;
	try {
		const certPath = join(directory, "cert.pem");
		const keyPath = join(directory, "key.pem");
		const openssl = Bun.spawnSync(
			[
				"openssl",
				"req",
				"-x509",
				"-newkey",
				"rsa:2048",
				"-sha256",
				"-nodes",
				"-days",
				"1",
				"-subj",
				"/CN=127.0.0.1",
				"-addext",
				"subjectAltName=IP:127.0.0.1",
				"-keyout",
				keyPath,
				"-out",
				certPath,
			],
			{ stderr: "ignore" },
		);
		if (openssl.exitCode !== 0) throw new Error(`openssl exited ${openssl.exitCode}`);
		const [cert, key] = await Promise.all([readFile(certPath, "utf8"), readFile(keyPath, "utf8")]);
		const ports = { fetch: new Set<number>(), session: new Set<number>() };
		const serveOptions = {
			hostname: "127.0.0.1",
			port: 0,
			async fetch(request: Request, server: { requestIP(request: Request): { port: number } | null }) {
				const mode = request.headers.get("x-bench-mode");
				if (mode === "fetch" || mode === "session") {
					const port = server.requestIP(request)?.port;
					if (port !== undefined) ports[mode].add(port);
				}
				const path = new URL(request.url).pathname;
				if (path === "/small") return new Response(SMALL);
				if (path === "/delayed") {
					await Bun.sleep(2);
					return new Response(SMALL);
				}
				if (path === "/large") return new Response(LARGE);
				if (path === "/gzip") return new Response(COMPRESSED, { headers: { "content-encoding": "gzip" } });
				if (path === "/slow") {
					await Bun.sleep(200);
					return new Response(SMALL);
				}
				if (path === "/redirect") return new Response(null, { status: 302, headers: { location: "/small" } });
				if (path === "/echo") return new Response(request.body, { headers: { "x-echo": request.headers.get("x-echo") ?? "" } });
				return new Response(null, { status: 404 });
			},
		};
		httpServer = Bun.serve(serveOptions);
		httpsServer = Bun.serve({ ...serveOptions, tls: { cert, key } });
		mtlsServer = Bun.serve({ ...serveOptions, tls: { cert, key, ca: cert, requestCert: true } });
		httpSession = new Bun.FetchSession({ proxy: false });
		httpsSession = new Bun.FetchSession({ proxy: false, tls: { ca: cert } });
		const mtlsOptions = { ca: cert, cert, key };
		mtlsSession = new Bun.FetchSession({ proxy: false, tls: mtlsOptions });
		const http = `http://127.0.0.1:${httpServer.port}`;
		const https = `https://127.0.0.1:${httpsServer.port}`;
		const mtls = `https://127.0.0.1:${mtlsServer.port}`;
		const tls = { ca: cert };

		const post = await httpSession.fetch(`${http}/echo`, {
			method: "POST",
			body: "session-body",
			headers: { "x-echo": "preserved" },
			redirect: "manual",
			decompress: false,
		});
		if (post.status !== 200 || post.headers.get("x-echo") !== "preserved" || (await post.text()) !== "session-body")
			throw new Error("Session POST/header/body check failed");
		const redirect = await httpSession.fetch(`${http}/redirect`, { redirect: "manual" });
		if (redirect.status !== 302 || redirect.headers.get("location") !== "/small") throw new Error("Manual redirect check failed");
		await redirect.body?.cancel();
		const compressed = await httpSession.fetch(`${http}/gzip`, { decompress: false });
		const compressedBytes = await compressed.bytes();
		if (
			compressed.headers.get("content-encoding") !== "gzip" ||
			compressedBytes.length !== COMPRESSED.length ||
			compressedBytes[0] !== 0x1f ||
			compressedBytes[1] !== 0x8b
		)
			throw new Error("Compressed response passthrough check failed");
		let aborted = false;
		try {
			await httpSession.fetch(`${http}/slow`, { signal: AbortSignal.timeout(10) });
		} catch {
			aborted = true;
		}
		if (!aborted) throw new Error("Abort signal check failed");
		await drain(await httpsSession.fetch(`${https}/small`), SMALL.length);
		await drain(await mtlsSession.fetch(`${mtls}/small`), SMALL.length);
		console.log(
			JSON.stringify({
				checks: "POST, headers, body, manual redirect, compressed passthrough, abort, custom CA TLS, client certificate: passed",
				bun: Bun.version,
			}),
		);

		if (!process.argv.includes("--mtls-only")) {
			await compare("HTTP 1 KiB sequential", `${http}/small`, 1, SMALL.length, httpSession);
			await compare("HTTP 1 KiB x16", `${http}/small`, 16, SMALL.length, httpSession);
			await compare("HTTPS custom CA 1 KiB sequential", `${https}/small`, 1, SMALL.length, httpsSession, tls);
			await compare("HTTPS custom CA 1 KiB x16", `${https}/small`, 16, SMALL.length, httpsSession, tls);
			await compare("HTTPS fresh CA object 1 KiB sequential", `${https}/small`, 1, SMALL.length, httpsSession, tls, true);
			await compare("HTTPS fresh CA object 1 KiB x16", `${https}/small`, 16, SMALL.length, httpsSession, tls, true);
			await compare("HTTPS 2 ms origin 1 KiB x16", `${https}/delayed`, 16, SMALL.length, httpsSession, tls, true);
			await compare("HTTP 1 MiB stream x4", `${http}/large`, 4, LARGE.length, httpSession);
		}
		config.masterKey = "a".repeat(32);
		const encrypted = await encryptSecret(key);
		const origin = {
			mtls_enabled: 1,
			mtls_certificate_pem: cert,
			mtls_encrypted_private_key: encrypted,
			mtls_ca_pem: cert,
		} as SiteOriginRecord;
		const makeTls = async () => (await originMtlsFetchOptions(origin)).tls;
		await compare("mTLS current per-request decrypt sequential", `${mtls}/small`, 1, SMALL.length, mtlsSession, mtlsOptions, false, makeTls);
		await compare("mTLS current per-request decrypt x16", `${mtls}/small`, 16, SMALL.length, mtlsSession, mtlsOptions, false, makeTls);
		await compare("mTLS cached TLS options x16", `${mtls}/small`, 16, SMALL.length, mtlsSession, mtlsOptions);
		await compare("mTLS current prep, 2 ms origin x16", `${mtls}/delayed`, 16, SMALL.length, mtlsSession, mtlsOptions, false, makeTls);
		await compare("mTLS cached TLS, 2 ms origin x16", `${mtls}/delayed`, 16, SMALL.length, mtlsSession, mtlsOptions);
		console.log(JSON.stringify({ distinctClientPorts: { fetch: ports.fetch.size, session: ports.session.size } }));
	} finally {
		httpSession?.close();
		httpsSession?.close();
		mtlsSession?.close();
		await httpServer?.stop(true);
		await httpsServer?.stop(true);
		await mtlsServer?.stop(true);
		await rm(directory, { recursive: true, force: true });
	}
}

await main();
