import type { udp } from "bun";
import { randomBytes } from "node:crypto";
import { lookup } from "node:dns/promises";
import { isIP } from "node:net";
import { hostname as systemHostname } from "node:os";
import { cidrContains, parseCidr, type ParsedCidr } from "../utils/ip.ts";
import { DatagramOpener, DatagramSealer } from "./datagram.ts";
import type { TunnelLogger } from "./gateway.ts";
import { Link, linkHandlers, pipe } from "./link.ts";
import {
	DATAGRAM_DATA,
	DATAGRAM_PROBE,
	DATAGRAM_PROBE_REPLY,
	DEFAULT_POOL_SIZE,
	FALLBACK_QUEUE_LIMIT_BYTES,
	FRAME_DATAGRAM,
	FrameReader,
	HANDSHAKE_TIMEOUT_MS,
	KEEPALIVE_INTERVAL_MS,
	MAX_CONTROL_FRAME_BYTES,
	MAX_DATA_CONNECTIONS,
	MAX_HANDSHAKE_FRAME_BYTES,
	MAX_SPEED_TEST_SECONDS,
	MAX_UDP_FLOWS,
	OPEN_TIMEOUT_MS,
	PEER_SILENCE_TIMEOUT_MS,
	PENDING_LIMIT_BYTES,
	TUNNEL_MAGIC,
	TUNNEL_PROTOCOL_VERSION,
	TUNNEL_SERVER_NAME,
	TunnelProtocolError,
	UDP_PROBE_INTERVAL_MS,
	UDP_STALE_MS,
	decodeDatagramFrame,
	describeTlsSession,
	encodeDatagramFrame,
	encodeJsonFrame,
	frameJson,
	messageInteger,
	messageRate,
	messageString,
	normalizeFingerprint,
	tlsSessionProblem,
	type TunnelMessage,
} from "./protocol.ts";
import { LimiterPool, RateLimiter, allowDatagram } from "./throttle.ts";
import { decodeTunnelToken, normalizeTunnelEndpoints, parseTunnelEndpoint, type TunnelToken } from "./token.ts";

const TARGET_CONNECT_TIMEOUT_MS = 10_000;
const BACKOFF_STEPS_MS = [1_000, 2_000, 4_000, 8_000, 15_000, 30_000];
const REFUSED_RETRY_MS = 30_000;
const ALIAS_RETRY_MS = 5 * 60_000;
const STABLE_SESSION_MS = 30_000;
const STATS_INTERVAL_MS = 10_000;
const FLOW_IDLE_MS = 10 * 60_000;
const MAX_ENDPOINTS = 16;
const SPEED_TEST_CHUNK_BYTES = 64 * 1_024;

export interface AgentAllowRule {
	host: string | null;
	cidr: ParsedCidr | null;
	port: number | null;
}

export interface TunnelAgentOptions {
	token: string;
	version: string;
	log: TunnelLogger;
	allow?: AgentAllowRule[];
	hostname?: string;
	resolve?: (host: string) => Promise<string>;
}

export interface TunnelAgentServerStatus {
	endpoint: string;
	state: "connecting" | "online" | "waiting" | "duplicate" | "refused";
	node: string | null;
	udp: "direct" | "fallback" | "off";
	connections: number;
	detail: string | null;
}

export function parseAllowRules(value: string): AgentAllowRule[] {
	const rules: AgentAllowRule[] = [];
	for (const raw of value.split(/[\s,]+/u)) {
		const entry = raw.trim();
		if (!entry) continue;
		let target = entry;
		let port: number | null = null;
		const bracketed = /^\[([^\]]+)\](?::(\d{1,5}))?$/u.exec(entry);
		if (bracketed) {
			target = bracketed[1]!;
			port = bracketed[2] ? Number(bracketed[2]) : null;
		} else if (isIP(entry) !== 6 && !(entry.includes("/") && entry.split(":").length > 2)) {
			const split = /^(.+):(\d{1,5})$/u.exec(entry);
			if (split) {
				target = split[1]!;
				port = Number(split[2]);
			}
		}
		if (port !== null && (port < 1 || port > 65_535)) throw new Error(`"${entry}" has an invalid port`);
		if (target.includes("/") || isIP(target)) {
			const cidr = parseCidr(target);
			if (!cidr) throw new Error(`"${entry}" is not a valid address or network`);
			rules.push({ host: null, cidr, port });
		} else {
			if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/iu.test(target)) throw new Error(`"${entry}" is not a valid host name`);
			rules.push({ host: target.toLowerCase(), cidr: null, port });
		}
	}
	return rules;
}

function errorText(error: unknown): string {
	if (error instanceof Error) {
		const code = (error as NodeJS.ErrnoException).code;
		return code && !error.message.includes(code) ? `${error.message} (${code})` : error.message;
	}
	return String(error);
}

interface Dialed {
	link: Link;
	tls: { version: string | null; cipher: string | null; group: string | null };
	remoteAddress: string;
}

function dial(host: string, port: number, fingerprint: string): Promise<Dialed> {
	return new Promise<Dialed>((resolve, reject) => {
		const link = new Link();
		let settled = false;
		const fail = (error: Error): void => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			link.destroy();
			reject(error);
		};
		const timer = setTimeout(() => fail(new Error("the connection attempt timed out")), HANDSHAKE_TIMEOUT_MS);
		link.onClose = (error) => fail(error ?? new Error("the connection closed during the handshake"));
		Bun.connect<Link>({
			hostname: host,
			port,
			data: link,
			allowHalfOpen: true,
			tls: { rejectUnauthorized: false, serverName: TUNNEL_SERVER_NAME },
			socket: {
				...linkHandlers,
				open(socket) {
					link.attach(socket);
					if (settled) socket.terminate();
				},
				handshake(socket) {
					link.attach(socket);
					if (settled) {
						socket.terminate();
						return;
					}
					let presented = "";
					try {
						presented = normalizeFingerprint(
							String((socket as unknown as { getPeerCertificate(): { fingerprint256?: string } }).getPeerCertificate()?.fingerprint256 ?? ""),
						);
					} catch {}
					if (!presented || presented !== fingerprint) {
						fail(new Error("the server presented a certificate that does not match the tunnel token"));
						return;
					}
					const tls = describeTlsSession(socket);
					const problem = tlsSessionProblem(tls);
					if (problem) {
						fail(new Error(problem));
						return;
					}
					settled = true;
					clearTimeout(timer);
					link.onClose = () => {};
					resolve({ link, tls, remoteAddress: socket.remoteAddress });
				},
				connectError(_socket, error) {
					fail(error);
				},
			},
		}).catch((error) => fail(error instanceof Error ? error : new Error(String(error))));
	});
}

function connectTarget(address: string, port: number): Promise<Link> {
	return new Promise<Link>((resolve, reject) => {
		const link = new Link();
		let settled = false;
		const fail = (error: Error): void => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			link.destroy();
			reject(error);
		};
		const timer = setTimeout(() => fail(new Error("the connection attempt timed out")), TARGET_CONNECT_TIMEOUT_MS);
		link.onClose = (error) => fail(error ?? new Error("the connection closed"));
		Bun.connect<Link>({
			hostname: address,
			port,
			data: link,
			allowHalfOpen: true,
			socket: {
				...linkHandlers,
				open(socket) {
					link.attach(socket);
					if (settled) {
						socket.terminate();
						return;
					}
					settled = true;
					clearTimeout(timer);
					link.onClose = () => {};
					resolve(link);
				},
				connectError(_socket, error) {
					fail(error);
				},
			},
		}).catch((error) => fail(error instanceof Error ? error : new Error(String(error))));
	});
}

interface AgentData {
	link: Link;
	reader: FrameReader;
}

interface AgentFlow {
	id: number;
	socket: udp.ConnectedSocket<"buffer">;
	limiter: RateLimiter;
	usedAt: number;
}

class ServerLink {
	state: TunnelAgentServerStatus["state"] = "connecting";
	node: string | null = null;
	detail: string | null = null;
	online = false;
	readonly #agent: TunnelAgent;
	readonly #host: string;
	readonly #port: number;
	#control: Link | null = null;
	#reader = new FrameReader(MAX_CONTROL_FRAME_BYTES);
	#session = "";
	#dataKey = "";
	#generation = 0;
	#pool = DEFAULT_POOL_SIZE;
	readonly #idle = new Set<AgentData>();
	readonly #all = new Set<AgentData>();
	#opening = 0;
	#udp: udp.ConnectedSocket<"buffer"> | null = null;
	#sealer: DatagramSealer | null = null;
	#opener: DatagramOpener | null = null;
	readonly #flows = new Map<number, AgentFlow>();
	readonly #closedFlows = new Set<number>();
	readonly #probes = new Map<number, number>();
	#probeSeq = 0;
	#probesSent = 0;
	#probesReceived = 0;
	#udpLatencyMs: number | null = null;
	#udpReplyAt = 0;
	#pingAt = 0;
	#onlineAt = 0;
	#failures = 0;
	#timer: ReturnType<typeof setInterval> | null = null;
	#retry: ReturnType<typeof setTimeout> | null = null;
	#fillTimer: ReturnType<typeof setTimeout> | null = null;
	#ticks = 0;
	#stopped = false;

	constructor(
		agent: TunnelAgent,
		readonly endpoint: string,
	) {
		this.#agent = agent;
		const parsed = parseTunnelEndpoint(endpoint);
		this.#host = parsed.host;
		this.#port = parsed.port;
	}

	get connections(): number {
		return this.#all.size - this.#idle.size;
	}

	get udpPath(): TunnelAgentServerStatus["udp"] {
		if (!this.#udp) return "off";
		return this.#udpDirect() ? "direct" : "fallback";
	}

	start(): void {
		void this.#connect();
	}

	stop(): void {
		this.#stopped = true;
		if (this.#retry) clearTimeout(this.#retry);
		this.#retry = null;
		this.#teardown();
		this.#control?.end(1_000);
		this.#control = null;
	}

	#schedule(delayMs: number): void {
		if (this.#stopped || this.#retry) return;
		this.#retry = setTimeout(
			() => {
				this.#retry = null;
				void this.#connect();
			},
			Math.round(delayMs * (0.8 + Math.random() * 0.4)),
		);
	}

	#backoff(): number {
		const step = BACKOFF_STEPS_MS[Math.min(this.#failures, BACKOFF_STEPS_MS.length - 1)]!;
		this.#failures++;
		return step;
	}

	async #connect(): Promise<void> {
		if (this.#stopped || this.#control) return;
		this.state = "connecting";
		const token = this.#agent.token;
		let dialed: Dialed;
		try {
			dialed = await dial(this.#host, this.#port, token.fingerprint);
		} catch (error) {
			this.detail = errorText(error);
			this.state = "waiting";
			this.#agent.report(this.endpoint, `cannot reach ${this.endpoint}: ${this.detail}`);
			this.#schedule(this.#backoff());
			return;
		}
		if (this.#stopped) {
			dialed.link.destroy();
			return;
		}
		const link = dialed.link;
		const generation = ++this.#generation;
		this.#control = link;
		this.#reader = new FrameReader(MAX_CONTROL_FRAME_BYTES);
		const timer = setTimeout(() => {
			if (!this.online && this.#control === link) link.destroy();
		}, HANDSHAKE_TIMEOUT_MS);
		link.onClose = (error) => {
			clearTimeout(timer);
			this.#lost(link, error ? `the connection closed (${errorText(error)})` : "the connection closed");
		};
		link.onEnd = () => link.destroy();
		link.onData = (chunk) => {
			try {
				this.#reader.push(chunk);
				this.#readControl(link, generation, dialed);
			} catch (error) {
				this.detail = errorText(error);
				link.destroy();
			}
		};
		link.write(TUNNEL_MAGIC);
		link.write(
			encodeJsonFrame({
				kind: "control",
				v: TUNNEL_PROTOCOL_VERSION,
				tunnel: token.tunnelId,
				secret: token.secret,
				agent: {
					version: this.#agent.version,
					hostname: this.#agent.hostname,
					platform: `${process.platform}/${process.arch}`,
					keyExchange: dialed.tls.group,
				},
			}),
		);
	}

	#send(message: TunnelMessage): void {
		this.#control?.write(encodeJsonFrame(message));
	}

	#readControl(link: Link, generation: number, dialed: Dialed): void {
		for (let frame = this.#reader.next(); frame; frame = this.#reader.next()) {
			if (this.#control !== link || generation !== this.#generation) return;
			if (frame.type === FRAME_DATAGRAM) {
				const { flow, payload } = decodeDatagramFrame(frame);
				this.#toTarget(flow, payload);
				continue;
			}
			const message = frameJson(frame);
			switch (message.type) {
				case "error":
					this.state = "refused";
					this.detail = typeof message.message === "string" ? message.message.slice(0, 300) : "The server refused this agent";
					this.#agent.log.error(`Tunnel agent: ${this.endpoint} refused this agent. ${this.detail}`);
					this.#failures = Math.max(this.#failures, BACKOFF_STEPS_MS.length);
					link.destroy();
					return;
				case "welcome":
					void this.#welcome(link, message, dialed);
					break;
				case "close":
					this.detail = typeof message.reason === "string" ? message.reason.slice(0, 300) : null;
					break;
				case "ping":
					this.#pingAt = performance.now();
					this.#send({ type: "pong", id: message.id });
					break;
				case "need": {
					const count = Math.min(64, Math.max(1, Number(message.count) || 1));
					for (let index = 0; index < count; index++) this.#openData();
					break;
				}
				case "config":
					this.#agent.setLimits(messageRate(message, "toHomeBps"), messageRate(message, "fromHomeBps"));
					if (Array.isArray(message.endpoints)) this.#agent.learn(message.endpoints.filter((entry): entry is string => typeof entry === "string"));
					break;
				case "limits":
					this.#agent.setRouteLimits(messageString(message, "key", 200), messageRate(message, "toHomeBps"), messageRate(message, "fromHomeBps"));
					break;
				case "udp-open":
					void this.#openFlow(message);
					break;
				case "udp-close":
					this.#closeFlow(messageInteger(message, "flow", 1, 0xffff_ffff));
					break;
				default:
					break;
			}
		}
	}

	async #welcome(link: Link, message: TunnelMessage, dialed: Dialed): Promise<void> {
		if (this.online) return;
		const node = messageString(message, "node", 128);
		if (!this.#agent.claim(node, this)) {
			this.state = "duplicate";
			this.node = node;
			this.detail = "This address reaches a server the agent is already connected to";
			this.#failures = 0;
			link.destroy();
			return;
		}
		this.node = node;
		this.#session = messageString(message, "session", 128);
		this.#dataKey = messageString(message, "dataKey", 128);
		this.#pool = Math.min(64, Math.max(1, Number(message.pool) || DEFAULT_POOL_SIZE));
		this.#agent.setLimits(messageRate(message, "toHomeBps"), messageRate(message, "fromHomeBps"));
		this.online = true;
		this.state = "online";
		this.detail = null;
		this.#onlineAt = performance.now();
		this.#pingAt = performance.now();
		this.#send({ type: "attach" });
		const udpConfig = (message.udp && typeof message.udp === "object" ? message.udp : {}) as Record<string, unknown>;
		const udpPort = Number(udpConfig.port) || 0;
		if (udpPort > 0 && typeof udpConfig.tag === "string" && typeof udpConfig.keyToHome === "string" && typeof udpConfig.keyFromHome === "string") {
			try {
				const tag = Buffer.from(udpConfig.tag, "hex");
				this.#sealer = new DatagramSealer(Buffer.from(udpConfig.keyFromHome, "base64"), tag);
				this.#opener = new DatagramOpener(Buffer.from(udpConfig.keyToHome, "base64"), tag);
				const socket = await Bun.udpSocket({
					binaryType: "buffer",
					connect: { hostname: dialed.remoteAddress, port: udpPort },
					socket: { data: (_socket, data) => this.#fromServer(data), error: () => {} },
				});
				if (this.#control === link && this.online) this.#udp = socket;
				else socket.close();
			} catch (error) {
				this.#agent.log.warn(`Tunnel agent: UDP to ${this.endpoint} is unavailable, so UDP traffic travels over TCP`, { error: errorText(error) });
			}
		}
		if (this.#control !== link || !this.online) return;
		this.#timer = setInterval(() => this.#tick(), 1_000);
		this.#fillTimer = setTimeout(() => {
			this.#fillTimer = null;
			this.#probe();
		}, 300);
		this.#fill();
		this.#agent.log.info(`Tunnel agent: connected to ${this.endpoint}`, {
			server: node,
			serverVersion: typeof message.version === "string" ? message.version : null,
			cipher: dialed.tls.cipher,
			keyExchange: dialed.tls.group,
		});
		if (Array.isArray(message.endpoints)) this.#agent.learn(message.endpoints.filter((entry): entry is string => typeof entry === "string"));
	}

	#lost(link: Link, reason: string): void {
		if (this.#control !== link) return;
		this.#control = null;
		const wasOnline = this.online;
		const stable = wasOnline && performance.now() - this.#onlineAt > STABLE_SESSION_MS;
		this.#teardown();
		if (this.#stopped) return;
		if (this.state === "duplicate") {
			this.#schedule(ALIAS_RETRY_MS);
			return;
		}
		if (this.state === "refused") {
			this.#schedule(REFUSED_RETRY_MS);
			return;
		}
		this.state = "waiting";
		if (wasOnline) this.#agent.log.warn(`Tunnel agent: lost ${this.endpoint} because ${this.detail ?? reason}. Reconnecting`);
		else this.#agent.report(this.endpoint, `could not start a session with ${this.endpoint}: ${this.detail ?? reason}`);
		if (stable) this.#failures = 0;
		this.#schedule(this.#backoff());
	}

	#teardown(): void {
		if (this.online) this.#agent.release(this.node, this);
		this.online = false;
		this.#generation++;
		if (this.#timer) clearInterval(this.#timer);
		this.#timer = null;
		if (this.#fillTimer) clearTimeout(this.#fillTimer);
		this.#fillTimer = null;
		for (const data of [...this.#all]) data.link.destroy();
		this.#all.clear();
		this.#idle.clear();
		for (const flow of this.#flows.values()) flow.socket.close();
		this.#flows.clear();
		this.#closedFlows.clear();
		this.#probes.clear();
		this.#udp?.close();
		this.#udp = null;
		this.#sealer = null;
		this.#opener = null;
		this.#udpReplyAt = 0;
	}

	#tick(): void {
		const now = performance.now();
		this.#ticks++;
		if (now - this.#pingAt > PEER_SILENCE_TIMEOUT_MS) {
			this.detail = "the server stopped answering";
			this.#control?.destroy();
			return;
		}
		if (this.#ticks % Math.round(KEEPALIVE_INTERVAL_MS / 1_000) === 0) {
			const keepalive = encodeJsonFrame({ type: "keepalive" });
			let spare = this.#idle.size - this.#pool * 2;
			for (const data of [...this.#idle]) {
				if (spare > 0) {
					spare--;
					data.link.destroy();
				} else data.link.write(keepalive);
			}
			this.#fill();
		}
		if (this.#ticks % Math.round(STATS_INTERVAL_MS / 1_000) === 0) {
			this.#send({
				type: "stats",
				udp: { direct: this.#udpDirect(), sent: this.#probesSent, received: this.#probesReceived, latencyMs: this.#udpLatencyMs },
				servers: this.#agent.servers(),
			});
		}
		if (this.#ticks % Math.round(UDP_PROBE_INTERVAL_MS / 1_000) === 0) this.#probe();
		if (this.#ticks % 60 === 0) {
			const wall = Date.now();
			for (const flow of [...this.#flows.values()]) {
				if (wall - flow.usedAt <= FLOW_IDLE_MS) continue;
				this.#closeFlow(flow.id);
				this.#send({ type: "udp-closed", flow: flow.id, error: "The UDP flow was idle for too long" });
			}
		}
	}

	#fill(): void {
		if (!this.online) return;
		const missing = this.#pool - (this.#idle.size + this.#opening);
		for (let index = 0; index < missing; index++) this.#openData();
	}

	#fillLater(): void {
		if (!this.online || this.#fillTimer) return;
		this.#fillTimer = setTimeout(() => {
			this.#fillTimer = null;
			this.#fill();
		}, 1_000);
	}

	#openData(): void {
		if (!this.online || this.#all.size + this.#opening >= MAX_DATA_CONNECTIONS) return;
		const generation = this.#generation;
		this.#opening++;
		dial(this.#host, this.#port, this.#agent.token.fingerprint).then(
			({ link }) => {
				this.#opening--;
				if (!this.online || generation !== this.#generation) {
					link.destroy();
					return;
				}
				const data: AgentData = { link, reader: new FrameReader(MAX_HANDSHAKE_FRAME_BYTES) };
				this.#idle.add(data);
				this.#all.add(data);
				link.onClose = () => {
					this.#idle.delete(data);
					this.#all.delete(data);
					this.#fillLater();
				};
				link.onEnd = () => link.destroy();
				link.onData = (chunk) => {
					try {
						data.reader.push(chunk);
						const frame = data.reader.next();
						if (!frame) return;
						const message = frameJson(frame);
						this.#idle.delete(data);
						this.#fill();
						if (message.type === "open") void this.#openTarget(data, message);
						else if (message.type === "test") this.#runTest(data, message);
						else throw new TunnelProtocolError("Unknown request");
					} catch {
						link.destroy();
					}
				};
				link.write(TUNNEL_MAGIC);
				link.write(encodeJsonFrame({ kind: "data", session: this.#session, key: this.#dataKey }));
			},
			() => {
				this.#opening--;
				this.#fillLater();
			},
		);
	}

	async #openTarget(data: AgentData, message: TunnelMessage): Promise<void> {
		const link = data.link;
		const rest = data.reader.take();
		const early: Buffer[] = rest.byteLength > 0 ? [rest] : [];
		let earlyBytes = rest.byteLength;
		let gone = false;
		let target: Link | null = null;
		link.onData = (chunk) => {
			early.push(Buffer.from(chunk));
			earlyBytes += chunk.byteLength;
			if (earlyBytes >= PENDING_LIMIT_BYTES) link.pause();
		};
		link.onEnd = () => {};
		link.onClose = () => {
			gone = true;
			this.#all.delete(data);
			target?.destroy();
		};
		let label = "the target";
		try {
			const host = messageString(message, "host", 253);
			const port = messageInteger(message, "port", 1, 65_535);
			const key = messageString(message, "key", 200);
			label = `${host}:${port}`;
			const address = await this.#agent.resolveAllowed(host, port);
			target = await connectTarget(address, port);
			if (gone) {
				target.destroy();
				return;
			}
			link.write(encodeJsonFrame({ type: "opened" }));
			link.resume();
			pipe({
				a: link,
				b: target,
				limitAToB: this.#agent.toHomeLimiters(key, messageRate(message, "toHomeBps")),
				limitBToA: this.#agent.fromHomeLimiters(key, messageRate(message, "fromHomeBps")),
				pendingA: early,
				onClose: () => this.#all.delete(data),
			});
		} catch (error) {
			this.#agent.targetFailures++;
			const detail = `The agent could not reach ${label}: ${errorText(error)}`;
			this.#agent.report(`target:${label}`, detail);
			if (gone) return;
			link.write(encodeJsonFrame({ type: "failed", error: detail }));
			link.end(2_000);
		}
	}

	#runTest(data: AgentData, message: TunnelMessage): void {
		const link = data.link;
		const rest = data.reader.take();
		const seconds = Math.min(MAX_SPEED_TEST_SECONDS, Math.max(1, Number(message.seconds) || 5));
		link.write(encodeJsonFrame({ type: "opened" }));
		if (message.mode === "sink") {
			const id = typeof message.id === "string" ? message.id : "";
			let bytes = 0;
			let firstBytes = rest.byteLength;
			let first = rest.byteLength > 0 ? performance.now() : 0;
			let last = first;
			let reported = false;
			const report = (): void => {
				if (reported) return;
				reported = true;
				this.#send({ type: "test-result", id, bytes, ms: last - first });
				this.#all.delete(data);
				link.end(2_000);
			};
			link.onData = (chunk) => {
				const now = performance.now();
				if (first === 0) {
					first = now;
					firstBytes = chunk.byteLength;
				} else bytes += chunk.byteLength;
				last = now;
			};
			link.onEnd = report;
			link.onClose = report;
			void firstBytes;
			return;
		}
		if (message.mode === "source") {
			const chunk = randomBytes(SPEED_TEST_CHUNK_BYTES);
			const deadline = performance.now() + seconds * 1_000;
			const pump = (): void => {
				let burst = 0;
				while (!link.closed && performance.now() < deadline) {
					if (!link.write(chunk)) return;
					burst += chunk.byteLength;
					if (burst >= 8 * 1_024 * 1_024) {
						setImmediate(pump);
						return;
					}
				}
				link.onDrain = () => {};
				link.end(15_000);
			};
			link.onData = () => {};
			link.onEnd = () => {};
			link.onDrain = pump;
			link.onClose = () => this.#all.delete(data);
			pump();
			return;
		}
		link.destroy();
	}

	#udpDirect(now = performance.now()): boolean {
		return this.#udp !== null && this.#udpReplyAt > 0 && now - this.#udpReplyAt < UDP_STALE_MS;
	}

	#probe(): void {
		if (!this.#udp || !this.#sealer) return;
		const now = performance.now();
		for (const [sequence, sentAt] of this.#probes) if (now - sentAt > UDP_STALE_MS) this.#probes.delete(sequence);
		const sequence = (this.#probeSeq = (this.#probeSeq + 1) >>> 0);
		const payload = Buffer.alloc(8);
		payload.writeUInt32BE(sequence, 0);
		this.#probes.set(sequence, now);
		this.#probesSent++;
		try {
			this.#udp.send(this.#sealer.seal(DATAGRAM_PROBE, 0, payload));
		} catch {}
	}

	#fromServer(packet: Buffer): void {
		const opened = this.#opener?.open(packet);
		if (!opened) return;
		if (opened.type === DATAGRAM_PROBE_REPLY) {
			if (opened.payload.byteLength < 4) return;
			const sentAt = this.#probes.get(opened.payload.readUInt32BE(0));
			if (sentAt === undefined) return;
			this.#probes.delete(opened.payload.readUInt32BE(0));
			const now = performance.now();
			this.#udpLatencyMs = now - sentAt;
			this.#udpReplyAt = now;
			this.#probesReceived++;
		} else if (opened.type === DATAGRAM_PROBE) {
			try {
				if (this.#sealer) this.#udp?.send(this.#sealer.seal(DATAGRAM_PROBE_REPLY, 0, opened.payload));
			} catch {}
		} else if (opened.type === DATAGRAM_DATA) this.#toTarget(opened.flow, opened.payload);
	}

	#toTarget(flowId: number, payload: Buffer): void {
		const flow = this.#flows.get(flowId);
		if (!flow) return;
		flow.usedAt = Date.now();
		try {
			flow.socket.send(payload);
		} catch {}
	}

	#fromTarget(flow: AgentFlow, payload: Buffer): void {
		if (!this.online || this.#flows.get(flow.id) !== flow) return;
		flow.usedAt = Date.now();
		if (!allowDatagram([this.#agent.fromHome, flow.limiter], payload.byteLength)) return;
		try {
			if (this.#udp && this.#sealer && this.#udpDirect()) this.#udp.send(this.#sealer.seal(DATAGRAM_DATA, flow.id, payload));
			else if (this.#control && this.#control.queuedBytes <= FALLBACK_QUEUE_LIMIT_BYTES) this.#control.write(encodeDatagramFrame(flow.id, payload));
		} catch {}
	}

	async #openFlow(message: TunnelMessage): Promise<void> {
		let id = 0;
		const generation = this.#generation;
		let label = "the target";
		try {
			id = messageInteger(message, "flow", 1, 0xffff_ffff);
			const host = messageString(message, "host", 253);
			const port = messageInteger(message, "port", 1, 65_535);
			const key = messageString(message, "key", 200);
			label = `${host}:${port}`;
			if (this.#flows.size >= MAX_UDP_FLOWS) throw new Error("the agent carries too many UDP flows");
			this.#closedFlows.delete(id);
			const address = await this.#agent.resolveAllowed(host, port);
			const flow: AgentFlow = {
				id,
				socket: null as unknown as udp.ConnectedSocket<"buffer">,
				limiter: this.#agent.fromHomeRoute(key, messageRate(message, "fromHomeBps")),
				usedAt: Date.now(),
			};
			flow.socket = await Bun.udpSocket({
				binaryType: "buffer",
				connect: { hostname: address, port },
				socket: { data: (_socket, data) => this.#fromTarget(flow, data), error: () => {} },
			});
			if (generation !== this.#generation || this.#closedFlows.delete(id)) {
				flow.socket.close();
				return;
			}
			this.#flows.get(id)?.socket.close();
			this.#flows.set(id, flow);
			this.#send({ type: "udp-opened", flow: id, ok: true });
		} catch (error) {
			this.#agent.targetFailures++;
			const detail = `The agent could not open UDP to ${label}: ${errorText(error)}`;
			this.#agent.report(`target:${label}`, detail);
			if (id > 0 && generation === this.#generation) this.#send({ type: "udp-opened", flow: id, ok: false, error: detail });
		}
	}

	#closeFlow(id: number): void {
		const flow = this.#flows.get(id);
		if (!flow) {
			if (this.#closedFlows.size < 10_000) this.#closedFlows.add(id);
			return;
		}
		this.#flows.delete(id);
		flow.socket.close();
	}
}

export class TunnelAgent {
	readonly token: TunnelToken;
	readonly version: string;
	readonly hostname: string;
	readonly log: TunnelLogger;
	readonly fromHome = new RateLimiter(0);
	targetFailures = 0;
	readonly #toHomeGuard = new RateLimiter(0, 1);
	readonly #fromHomeRoutes = new LimiterPool();
	readonly #toHomeRoutes = new LimiterPool(1);
	readonly #allow: AgentAllowRule[];
	readonly #resolve: (host: string) => Promise<string>;
	readonly #servers = new Map<string, ServerLink>();
	readonly #nodes = new Map<string, ServerLink>();
	readonly #reported = new Map<string, number>();
	#started = false;
	#stopped = false;

	constructor(options: TunnelAgentOptions) {
		this.token = decodeTunnelToken(options.token);
		this.version = options.version;
		this.hostname = options.hostname ?? systemHostname();
		this.log = options.log;
		this.#allow = options.allow ?? [];
		this.#resolve = options.resolve ?? (async (host) => (await lookup(host)).address);
	}

	start(): void {
		if (this.#started) return;
		this.#started = true;
		for (const endpoint of this.token.endpoints) this.#add(endpoint);
	}

	async stop(): Promise<void> {
		this.#stopped = true;
		for (const server of this.#servers.values()) server.stop();
		this.#servers.clear();
		this.#nodes.clear();
	}

	#add(endpoint: string): void {
		if (this.#stopped || this.#servers.has(endpoint) || this.#servers.size >= MAX_ENDPOINTS) return;
		const server = new ServerLink(this, endpoint);
		this.#servers.set(endpoint, server);
		server.start();
	}

	learn(endpoints: string[]): void {
		let normalized: string[];
		try {
			normalized = endpoints.length > 0 ? normalizeTunnelEndpoints(endpoints) : [];
		} catch {
			return;
		}
		if (normalized.length === 0) return;
		const wanted = new Set([...this.token.endpoints, ...normalized]);
		for (const [endpoint, server] of [...this.#servers]) {
			if (wanted.has(endpoint) || server.online) continue;
			server.stop();
			this.#servers.delete(endpoint);
		}
		for (const endpoint of normalized) {
			if (this.#servers.has(endpoint)) continue;
			this.log.info(`Tunnel agent: the server announced another address, ${endpoint}`);
			this.#add(endpoint);
		}
	}

	claim(node: string, server: ServerLink): boolean {
		const owner = this.#nodes.get(node);
		if (owner && owner !== server && owner.online) return false;
		this.#nodes.set(node, server);
		return true;
	}

	release(node: string | null, server: ServerLink): void {
		if (node && this.#nodes.get(node) === server) this.#nodes.delete(node);
	}

	servers(): string[] {
		return [...this.#nodes.entries()].filter(([, server]) => server.online).map(([node]) => node);
	}

	setLimits(toHomeBps: number, fromHomeBps: number): void {
		this.fromHome.setRate(fromHomeBps);
		this.#toHomeGuard.setRate(toHomeBps);
	}

	setRouteLimits(key: string, toHomeBps: number, fromHomeBps: number): void {
		this.#toHomeRoutes.get(key, toHomeBps);
		this.#fromHomeRoutes.get(key, fromHomeBps);
	}

	toHomeLimiters(key: string, bitsPerSecond: number): RateLimiter[] {
		return [this.#toHomeGuard, this.#toHomeRoutes.get(key, bitsPerSecond)];
	}

	fromHomeLimiters(key: string, bitsPerSecond: number): RateLimiter[] {
		return [this.fromHome, this.fromHomeRoute(key, bitsPerSecond)];
	}

	fromHomeRoute(key: string, bitsPerSecond: number): RateLimiter {
		return this.#fromHomeRoutes.get(key, bitsPerSecond);
	}

	async resolveAllowed(host: string, port: number): Promise<string> {
		const bare = host.replace(/^\[|\]$/gu, "");
		let address: string;
		if (isIP(bare)) address = bare;
		else {
			try {
				address = await this.#resolve(bare);
			} catch (error) {
				throw new Error(`the name ${bare} could not be resolved (${errorText(error)})`);
			}
		}
		if (this.#allow.length > 0) {
			const name = bare.toLowerCase();
			const allowed = this.#allow.some(
				(rule) =>
					(rule.port === null || rule.port === port) && (rule.host !== null ? rule.host === name : rule.cidr !== null && cidrContains(rule.cidr, address)),
			);
			if (!allowed) throw new Error("BG_AGENT_ALLOW on this agent does not list that destination");
		}
		return address;
	}

	report(key: string, message: string): void {
		const now = Date.now();
		if (now - (this.#reported.get(key) ?? 0) < 60_000) return;
		if (this.#reported.size > 1_000) this.#reported.clear();
		this.#reported.set(key, now);
		this.log.warn(`Tunnel agent: ${message}`);
	}

	status(): { servers: TunnelAgentServerStatus[]; online: boolean; targetFailures: number } {
		const servers = [...this.#servers.values()].map((server) => ({
			endpoint: server.endpoint,
			state: server.state,
			node: server.node,
			udp: server.udpPath,
			connections: server.connections,
			detail: server.detail,
		}));
		return { servers, online: servers.some((server) => server.state === "online"), targetFailures: this.targetFailures };
	}
}
