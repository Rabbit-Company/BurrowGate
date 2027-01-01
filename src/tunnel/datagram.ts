import { createCipheriv, createDecipheriv } from "node:crypto";

export const DATAGRAM_TAG_BYTES = 8;
export const DATAGRAM_HEADER_BYTES = 16;
export const DATAGRAM_AUTH_BYTES = 16;
export const DATAGRAM_INNER_HEADER_BYTES = 5;
export const DATAGRAM_OVERHEAD_BYTES = DATAGRAM_HEADER_BYTES + DATAGRAM_AUTH_BYTES + DATAGRAM_INNER_HEADER_BYTES;
export const DATAGRAM_KEY_BYTES = 32;

const REPLAY_WINDOW = 2_048;
const MAX_COUNTER = Number.MAX_SAFE_INTEGER - 1;
const TWO_32 = 0x1_0000_0000;

export interface OpenedDatagram {
	type: number;
	flow: number;
	payload: Buffer;
}

export class ReplayWindow {
	#highest = -1;
	#seen = new Uint8Array(REPLAY_WINDOW);

	check(counter: number): boolean {
		if (counter > this.#highest) return true;
		if (this.#highest - counter >= REPLAY_WINDOW) return false;
		return this.#seen[counter % REPLAY_WINDOW] === 0;
	}

	mark(counter: number): void {
		if (counter > this.#highest) {
			if (counter - this.#highest >= REPLAY_WINDOW) this.#seen.fill(0);
			else for (let value = this.#highest + 1; value <= counter; value++) this.#seen[value % REPLAY_WINDOW] = 0;
			this.#highest = counter;
		}
		this.#seen[counter % REPLAY_WINDOW] = 1;
	}
}

function assertKey(key: Uint8Array, tag: Uint8Array): void {
	if (key.byteLength !== DATAGRAM_KEY_BYTES) throw new Error("Datagram keys must be 32 bytes");
	if (tag.byteLength !== DATAGRAM_TAG_BYTES) throw new Error("Datagram session tags must be 8 bytes");
}

export class DatagramSealer {
	readonly #key: Buffer;
	readonly #tag: Buffer;
	#counter = 0;

	constructor(key: Uint8Array, tag: Uint8Array) {
		assertKey(key, tag);
		this.#key = Buffer.from(key);
		this.#tag = Buffer.from(tag);
	}

	seal(type: number, flow: number, payload: Uint8Array): Buffer {
		if (this.#counter >= MAX_COUNTER) throw new Error("Datagram counter is exhausted");
		const counter = this.#counter++;
		const packet = Buffer.allocUnsafe(DATAGRAM_OVERHEAD_BYTES + payload.byteLength);
		this.#tag.copy(packet, 0);
		packet.writeUInt32BE(Math.floor(counter / TWO_32), 8);
		packet.writeUInt32BE(counter >>> 0, 12);
		const nonce = Buffer.alloc(12);
		packet.copy(nonce, 4, 8, 16);
		const inner = Buffer.allocUnsafe(DATAGRAM_INNER_HEADER_BYTES + payload.byteLength);
		inner[0] = type;
		inner.writeUInt32BE(flow >>> 0, 1);
		inner.set(payload, DATAGRAM_INNER_HEADER_BYTES);
		const cipher = createCipheriv("aes-256-gcm", this.#key, nonce);
		cipher.setAAD(packet.subarray(0, DATAGRAM_HEADER_BYTES));
		const sealed = cipher.update(inner);
		cipher.final();
		sealed.copy(packet, DATAGRAM_HEADER_BYTES);
		cipher.getAuthTag().copy(packet, DATAGRAM_HEADER_BYTES + sealed.byteLength);
		return packet;
	}
}

export class DatagramOpener {
	readonly #key: Buffer;
	readonly #tag: Buffer;
	readonly #window = new ReplayWindow();

	constructor(key: Uint8Array, tag: Uint8Array) {
		assertKey(key, tag);
		this.#key = Buffer.from(key);
		this.#tag = Buffer.from(tag);
	}

	open(packet: Uint8Array): OpenedDatagram | null {
		if (packet.byteLength < DATAGRAM_OVERHEAD_BYTES) return null;
		const view = Buffer.from(packet.buffer, packet.byteOffset, packet.byteLength);
		if (!view.subarray(0, DATAGRAM_TAG_BYTES).equals(this.#tag)) return null;
		const counter = view.readUInt32BE(8) * TWO_32 + view.readUInt32BE(12);
		if (counter > MAX_COUNTER || !this.#window.check(counter)) return null;
		const nonce = Buffer.alloc(12);
		view.copy(nonce, 4, 8, 16);
		const authStart = view.byteLength - DATAGRAM_AUTH_BYTES;
		let inner: Buffer;
		try {
			const decipher = createDecipheriv("aes-256-gcm", this.#key, nonce);
			decipher.setAAD(view.subarray(0, DATAGRAM_HEADER_BYTES));
			decipher.setAuthTag(view.subarray(authStart));
			inner = decipher.update(view.subarray(DATAGRAM_HEADER_BYTES, authStart));
			decipher.final();
		} catch {
			return null;
		}
		if (inner.byteLength < DATAGRAM_INNER_HEADER_BYTES || !this.#window.check(counter)) return null;
		this.#window.mark(counter);
		return { type: inner[0]!, flow: inner.readUInt32BE(1), payload: inner.subarray(DATAGRAM_INNER_HEADER_BYTES) };
	}
}

export function datagramTag(packet: Uint8Array): string | null {
	if (packet.byteLength < DATAGRAM_OVERHEAD_BYTES) return null;
	return Buffer.from(packet.buffer, packet.byteOffset, DATAGRAM_TAG_BYTES).toString("hex");
}
