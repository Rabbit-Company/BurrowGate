export const TUNNEL_PROTOCOL_VERSION = 1;
export const TUNNEL_MAGIC = Buffer.from("BGT1", "ascii");
export const TUNNEL_SERVER_NAME = "burrowgate-tunnel";

export const FRAME_JSON = 0;
export const FRAME_DATAGRAM = 1;

export const MAX_HANDSHAKE_FRAME_BYTES = 8 * 1_024;
export const MAX_CONTROL_FRAME_BYTES = 128 * 1_024;

export const HANDSHAKE_TIMEOUT_MS = 10_000;
export const PING_INTERVAL_MS = 5_000;
export const PEER_SILENCE_TIMEOUT_MS = 20_000;
export const KEEPALIVE_INTERVAL_MS = 20_000;
export const IDLE_CONNECTION_TIMEOUT_MS = 65_000;
export const OPEN_TIMEOUT_MS = 15_000;
export const UDP_PROBE_INTERVAL_MS = 5_000;
export const UDP_STALE_MS = 16_000;
export const DEFAULT_POOL_SIZE = 4;
export const MAX_DATA_CONNECTIONS = 4_096;
export const MAX_UDP_FLOWS = 65_536;
export const FALLBACK_QUEUE_LIMIT_BYTES = 4 * 1_024 * 1_024;
export const PENDING_LIMIT_BYTES = 256 * 1_024;
export const MAX_SPEED_TEST_SECONDS = 30;

export const DATAGRAM_DATA = 1;
export const DATAGRAM_PROBE = 2;
export const DATAGRAM_PROBE_REPLY = 3;

export class TunnelProtocolError extends Error {
	constructor(message: string) {
		super(message);
		this.name = "TunnelProtocolError";
	}
}

export interface Frame {
	type: number;
	payload: Buffer;
}

export type TunnelMessage = Record<string, unknown> & { type?: string; kind?: string };

const EMPTY = Buffer.alloc(0);

export function encodeFrame(type: number, payload: Uint8Array): Buffer {
	const frame = Buffer.allocUnsafe(5 + payload.byteLength);
	frame.writeUInt32BE(1 + payload.byteLength, 0);
	frame[4] = type;
	frame.set(payload, 5);
	return frame;
}

export function encodeJsonFrame(value: TunnelMessage): Buffer {
	return encodeFrame(FRAME_JSON, Buffer.from(JSON.stringify(value), "utf8"));
}

export function encodeDatagramFrame(flow: number, payload: Uint8Array): Buffer {
	const frame = Buffer.allocUnsafe(9 + payload.byteLength);
	frame.writeUInt32BE(5 + payload.byteLength, 0);
	frame[4] = FRAME_DATAGRAM;
	frame.writeUInt32BE(flow >>> 0, 5);
	frame.set(payload, 9);
	return frame;
}

export function decodeDatagramFrame(frame: Frame): { flow: number; payload: Buffer } {
	if (frame.payload.byteLength < 4) throw new TunnelProtocolError("Datagram frame is too short");
	return { flow: frame.payload.readUInt32BE(0), payload: frame.payload.subarray(4) };
}

export function frameJson(frame: Frame): TunnelMessage {
	if (frame.type !== FRAME_JSON) throw new TunnelProtocolError("Expected a message frame");
	let value: unknown;
	try {
		value = JSON.parse(frame.payload.toString("utf8"));
	} catch {
		throw new TunnelProtocolError("Message frame is not valid JSON");
	}
	if (!value || typeof value !== "object" || Array.isArray(value)) throw new TunnelProtocolError("Message frame is not an object");
	return value as TunnelMessage;
}

export class FrameReader {
	#buffer: Buffer = EMPTY;

	constructor(public maxFrameBytes: number) {}

	get bufferedBytes(): number {
		return this.#buffer.byteLength;
	}

	push(chunk: Uint8Array): void {
		this.#buffer = this.#buffer.byteLength > 0 ? Buffer.concat([this.#buffer, chunk]) : Buffer.from(chunk);
	}

	takeBytes(count: number): Buffer | null {
		if (this.#buffer.byteLength < count) return null;
		const head = this.#buffer.subarray(0, count);
		this.#buffer = this.#buffer.subarray(count);
		return head;
	}

	next(): Frame | null {
		if (this.#buffer.byteLength < 4) return null;
		const length = this.#buffer.readUInt32BE(0);
		if (length < 1 || length > this.maxFrameBytes) throw new TunnelProtocolError("Frame size is out of range");
		if (this.#buffer.byteLength < 4 + length) return null;
		const type = this.#buffer[4]!;
		const payload = this.#buffer.subarray(5, 4 + length);
		this.#buffer = this.#buffer.subarray(4 + length);
		return { type, payload };
	}

	take(): Buffer {
		const rest = this.#buffer;
		this.#buffer = EMPTY;
		return rest;
	}
}

export function messageString(message: TunnelMessage, field: string, maximum = 1_024): string {
	const value = message[field];
	if (typeof value !== "string" || value.length === 0 || value.length > maximum) throw new TunnelProtocolError(`Message field ${field} is missing`);
	return value;
}

export function messageInteger(message: TunnelMessage, field: string, minimum: number, maximum: number): number {
	const value = message[field];
	if (typeof value !== "number" || !Number.isInteger(value) || value < minimum || value > maximum) {
		throw new TunnelProtocolError(`Message field ${field} is out of range`);
	}
	return value;
}

export function messageRate(message: TunnelMessage, field: string): number {
	const value = message[field];
	return typeof value === "number" && Number.isFinite(value) && value > 0 ? Math.min(value, 1e12) : 0;
}

export function normalizeFingerprint(value: string): string {
	return value.replaceAll(":", "").trim().toLowerCase();
}

export function describeTlsSession(socket: unknown): { version: string | null; cipher: string | null; group: string | null } {
	const tls = socket as {
		getCipher?: () => { name?: string; standardName?: string; version?: string } | undefined;
		getEphemeralKeyInfo?: () => { name?: string } | undefined;
	};
	let cipher: { name?: string; standardName?: string; version?: string } | undefined;
	let group: string | null = null;
	try {
		cipher = tls.getCipher?.();
	} catch {}
	try {
		group = tls.getEphemeralKeyInfo?.()?.name ?? null;
	} catch {}
	return { version: cipher?.version ?? null, cipher: cipher?.standardName ?? cipher?.name ?? null, group };
}

export function tlsSessionProblem(session: { version: string | null; cipher: string | null }): string | null {
	if (session.version !== "TLSv1.3") return `The connection uses ${session.version ?? "an unknown TLS version"}, and the tunnel needs TLS 1.3`;
	if (session.cipher === null) return "The connection negotiated a cipher this server cannot read";
	return null;
}
