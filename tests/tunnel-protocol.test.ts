import { describe, expect, test } from "bun:test";
import { randomBytes } from "node:crypto";
import { parseAllowRules } from "../src/tunnel/agent.ts";
import { DATAGRAM_OVERHEAD_BYTES, DatagramOpener, DatagramSealer, ReplayWindow, datagramTag } from "../src/tunnel/datagram.ts";
import {
	DATAGRAM_DATA,
	FRAME_DATAGRAM,
	FRAME_JSON,
	FrameReader,
	TunnelProtocolError,
	decodeDatagramFrame,
	encodeDatagramFrame,
	encodeJsonFrame,
	frameJson,
	tlsSessionProblem,
} from "../src/tunnel/protocol.ts";
import { LimiterPool, RateLimiter, allowDatagram, throttleDelay } from "../src/tunnel/throttle.ts";
import { decodeTunnelToken, encodeTunnelToken, normalizeTunnelEndpoints } from "../src/tunnel/token.ts";
import { cidrContains } from "../src/utils/ip.ts";

describe("tunnel frames", () => {
	test("reassembles frames that arrive split across chunks", () => {
		const reader = new FrameReader(1_024);
		const wire = Buffer.concat([encodeJsonFrame({ type: "ping", id: 7 }), encodeDatagramFrame(42, Buffer.from("payload"))]);
		for (const byte of wire) reader.push(Buffer.from([byte]));
		const first = reader.next();
		expect(first?.type).toBe(FRAME_JSON);
		expect(frameJson(first!)).toEqual({ type: "ping", id: 7 });
		const second = reader.next();
		expect(second?.type).toBe(FRAME_DATAGRAM);
		const datagram = decodeDatagramFrame(second!);
		expect(datagram.flow).toBe(42);
		expect(datagram.payload.toString()).toBe("payload");
		expect(reader.next()).toBeNull();
	});

	test("refuses a frame larger than the limit before buffering it", () => {
		const reader = new FrameReader(64);
		const header = Buffer.alloc(4);
		header.writeUInt32BE(65, 0);
		reader.push(header);
		expect(() => reader.next()).toThrow(TunnelProtocolError);
	});

	test("refuses a frame that is not a JSON object", () => {
		const reader = new FrameReader(64);
		const body = Buffer.from("[1,2]");
		const frame = Buffer.alloc(5 + body.byteLength);
		frame.writeUInt32BE(1 + body.byteLength, 0);
		frame[4] = FRAME_JSON;
		body.copy(frame, 5);
		reader.push(frame);
		expect(() => frameJson(reader.next()!)).toThrow(TunnelProtocolError);
	});

	test("hands back bytes that follow the last frame", () => {
		const reader = new FrameReader(1_024);
		reader.push(Buffer.concat([encodeJsonFrame({ type: "open" }), Buffer.from("raw bytes")]));
		expect(frameJson(reader.next()!).type).toBe("open");
		expect(reader.take().toString()).toBe("raw bytes");
		expect(reader.bufferedBytes).toBe(0);
	});
});

describe("tunnel encryption policy", () => {
	test("accepts TLS 1.3 with AES-GCM and with ChaCha20 from machines without AES hardware", () => {
		expect(tlsSessionProblem({ version: "TLSv1.3", cipher: "TLS_AES_128_GCM_SHA256" })).toBeNull();
		expect(tlsSessionProblem({ version: "TLSv1.3", cipher: "TLS_AES_256_GCM_SHA384" })).toBeNull();
		expect(tlsSessionProblem({ version: "TLSv1.3", cipher: "TLS_CHACHA20_POLY1305_SHA256" })).toBeNull();
	});

	test("refuses older TLS and sessions it cannot read", () => {
		expect(tlsSessionProblem({ version: "TLSv1.2", cipher: "ECDHE-RSA-AES128-GCM-SHA256" })).toContain("TLS 1.3");
		expect(tlsSessionProblem({ version: "TLSv1.2", cipher: "ECDHE-RSA-CHACHA20-POLY1305" })).toContain("TLS 1.3");
		expect(tlsSessionProblem({ version: null, cipher: null })).not.toBeNull();
		expect(tlsSessionProblem({ version: "TLSv1.3", cipher: null })).not.toBeNull();
	});
});

describe("tunnel tokens", () => {
	const token = {
		endpoints: ["gateway.example.com:7844", "[2001:db8::1]:7844"],
		fingerprint: "ab".repeat(32),
		tunnelId: "tunnel_1",
		secret: randomBytes(32).toString("base64url"),
	};

	test("round trip", () => {
		const encoded = encodeTunnelToken(token);
		expect(encoded.startsWith("bgt1_")).toBe(true);
		expect(decodeTunnelToken(`  ${encoded}\n`)).toEqual(token);
	});

	test("refuses damaged tokens", () => {
		const encoded = encodeTunnelToken(token);
		expect(() => decodeTunnelToken(encoded.slice(5))).toThrow();
		expect(() => decodeTunnelToken(`${encoded.slice(0, 30)}`)).toThrow();
		expect(() => decodeTunnelToken(`bgt1_${Buffer.from(JSON.stringify({ v: 2 })).toString("base64url")}`)).toThrow("newer");
		expect(() => decodeTunnelToken(`bgt1_${Buffer.from(JSON.stringify({ v: 1, e: ["a:1"], f: "zz", i: "x", s: "short" })).toString("base64url")}`)).toThrow();
	});

	test("normalizes and validates server addresses", () => {
		expect(normalizeTunnelEndpoints(["Gateway.Example.com:7844", "gateway.example.com:7844", " 203.0.113.4:9000 "])).toEqual([
			"gateway.example.com:7844",
			"203.0.113.4:9000",
		]);
		expect(() => normalizeTunnelEndpoints(["gateway.example.com"])).toThrow();
		expect(() => normalizeTunnelEndpoints(["gateway.example.com:70000"])).toThrow();
		expect(() => normalizeTunnelEndpoints(["http://gateway.example.com:7844"])).toThrow();
		expect(() => normalizeTunnelEndpoints([])).toThrow();
	});
});

describe("tunnel datagrams", () => {
	const key = randomBytes(32);
	const tag = randomBytes(8);

	test("seals and opens a datagram", () => {
		const sealer = new DatagramSealer(key, tag);
		const opener = new DatagramOpener(key, tag);
		const payload = randomBytes(1_200);
		const packet = sealer.seal(DATAGRAM_DATA, 77, payload);
		expect(packet.byteLength).toBe(payload.byteLength + DATAGRAM_OVERHEAD_BYTES);
		expect(datagramTag(packet)).toBe(tag.toString("hex"));
		expect(packet.includes(payload.subarray(0, 32))).toBe(false);
		const opened = opener.open(packet);
		expect(opened?.type).toBe(DATAGRAM_DATA);
		expect(opened?.flow).toBe(77);
		expect(opened?.payload.equals(payload)).toBe(true);
	});

	test("drops replays, tampering, the wrong key and the wrong session", () => {
		const sealer = new DatagramSealer(key, tag);
		const opener = new DatagramOpener(key, tag);
		const packet = sealer.seal(DATAGRAM_DATA, 1, Buffer.from("once"));
		expect(opener.open(packet)).not.toBeNull();
		expect(opener.open(packet)).toBeNull();

		const tampered = Buffer.from(sealer.seal(DATAGRAM_DATA, 1, Buffer.from("tamper")));
		tampered[20] = tampered[20]! ^ 0xff;
		expect(opener.open(tampered)).toBeNull();

		const counterChanged = Buffer.from(sealer.seal(DATAGRAM_DATA, 1, Buffer.from("counter")));
		counterChanged[15] = counterChanged[15]! ^ 0x01;
		expect(opener.open(counterChanged)).toBeNull();

		const fresh = sealer.seal(DATAGRAM_DATA, 1, Buffer.from("fresh"));
		expect(new DatagramOpener(randomBytes(32), tag).open(fresh)).toBeNull();
		expect(new DatagramOpener(key, randomBytes(8)).open(fresh)).toBeNull();
		expect(opener.open(fresh.subarray(0, 20))).toBeNull();
		expect(opener.open(fresh)?.payload.toString()).toBe("fresh");
	});

	test("a forged packet cannot burn a counter the real one still needs", () => {
		const sealer = new DatagramSealer(key, tag);
		const opener = new DatagramOpener(key, tag);
		const real = sealer.seal(DATAGRAM_DATA, 1, Buffer.from("real"));
		const forged = Buffer.from(real);
		forged[forged.byteLength - 1] = forged[forged.byteLength - 1]! ^ 0x01;
		expect(opener.open(forged)).toBeNull();
		expect(opener.open(real)?.payload.toString()).toBe("real");
	});

	test("accepts reordered datagrams inside the window and drops ones that fell out of it", () => {
		const window = new ReplayWindow();
		for (const counter of [5, 3, 4, 0]) {
			expect(window.check(counter)).toBe(true);
			window.mark(counter);
		}
		expect(window.check(3)).toBe(false);
		expect(window.check(1)).toBe(true);
		window.mark(5_000);
		expect(window.check(2)).toBe(false);
		expect(window.check(4_000)).toBe(true);
		expect(window.check(5_000)).toBe(false);
	});
});

describe("tunnel speed limits", () => {
	test("no rate means no delay", () => {
		const limiter = new RateLimiter(0);
		expect(limiter.limited).toBe(false);
		expect(limiter.consume(10_000_000)).toBe(0);
		expect(limiter.allow(10_000_000)).toBe(true);
	});

	test("delays a stream so the average matches the configured rate", () => {
		const limiter = new RateLimiter(8_000_000);
		const start = performance.now() + 1;
		let now = start;
		let sent = 0;
		for (let index = 0; index < 400; index++) {
			const wait = limiter.consume(16_384, now);
			sent += 16_384;
			now += wait;
		}
		const megabits = (sent * 8) / ((now - start) / 1_000) / 1_000_000;
		expect(megabits).toBeGreaterThan(7.5);
		expect(megabits).toBeLessThan(9.5);
	});

	test("changing the rate applies to a limiter that is already in use", () => {
		const pool = new LimiterPool();
		const first = pool.get("origin:1", 1_000_000);
		expect(pool.get("origin:1", 4_000_000)).toBe(first);
		expect(first.bitsPerSecond).toBe(4_000_000);
	});

	test("the slowest limiter decides the delay", () => {
		const fast = new RateLimiter(80_000_000);
		const slow = new RateLimiter(800_000);
		expect(throttleDelay([fast, slow], 500_000)).toBeGreaterThan(throttleDelay([new RateLimiter(80_000_000)], 500_000));
	});

	test("a datagram one limiter refuses does not use up the allowance of the others", () => {
		const wide = new RateLimiter(80_000_000);
		const narrow = new RateLimiter(800_000);
		while (allowDatagram([narrow], 1_200));
		expect(allowDatagram([wide, narrow], 1_200)).toBe(false);
		expect(wide.has(2_000_000)).toBe(true);
	});

	test("datagrams still pass while a stream keeps the same limiter busy", () => {
		const limiter = new RateLimiter(8_000_000);
		expect(throttleDelay([limiter], 300_000)).toBeGreaterThan(0);
		expect(limiter.has(1_200)).toBe(false);
		expect(allowDatagram([limiter], 1_200)).toBe(true);
		while (allowDatagram([limiter], 1_200));
		expect(allowDatagram([limiter], 1_200)).toBe(false);
	});
});

describe("agent destination allowlist", () => {
	test("parses hosts, addresses, networks and ports", () => {
		const rules = parseAllowRules("192.168.1.0/24, nas.lan:443 127.0.0.1:8080\n[fd00::1]:22 fd00::/8");
		expect(rules).toHaveLength(5);
		expect(rules[0]!.port).toBeNull();
		expect(cidrContains(rules[0]!.cidr!, "192.168.1.77")).toBe(true);
		expect(cidrContains(rules[0]!.cidr!, "192.168.2.1")).toBe(false);
		expect(rules[1]).toEqual({ host: "nas.lan", cidr: null, port: 443 });
		expect(rules[2]!.port).toBe(8080);
		expect(rules[3]!.port).toBe(22);
		expect(cidrContains(rules[4]!.cidr!, "fd00::99")).toBe(true);
	});

	test("an empty list allows everything and bad entries are refused", () => {
		expect(parseAllowRules("  ")).toEqual([]);
		expect(() => parseAllowRules("10.0.0.0/99")).toThrow();
		expect(() => parseAllowRules("nas.lan:99999")).toThrow();
		expect(() => parseAllowRules("under_score.lan")).toThrow();
	});
});
