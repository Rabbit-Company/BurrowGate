const BYTES = "~bytes";
const UNDEFINED = "~undefined";
const ESCAPED = "~object";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

function pack(value: unknown): unknown {
	if (value === undefined) return { [UNDEFINED]: 1 };
	if (value === null || typeof value !== "object") {
		if (typeof value === "bigint") return Number(value);
		return value;
	}
	if (value instanceof Uint8Array) return { [BYTES]: Buffer.from(value.buffer, value.byteOffset, value.byteLength).toString("base64") };
	if (value instanceof ArrayBuffer) return { [BYTES]: Buffer.from(value).toString("base64") };
	if (value instanceof Date) return value.toISOString();
	if (Array.isArray(value)) return value.map(pack);
	const packed: Record<string, unknown> = {};
	let reserved = false;
	for (const [name, item] of Object.entries(value)) {
		if (item === undefined) continue;
		if (name === BYTES || name === UNDEFINED || name === ESCAPED) reserved = true;
		packed[name] = pack(item);
	}
	return reserved ? { [ESCAPED]: packed } : packed;
}

function unpack(value: unknown): unknown {
	if (value === null || typeof value !== "object") return value;
	if (Array.isArray(value)) return value.map(unpack);
	const record = value as Record<string, unknown>;
	const names = Object.keys(record);
	if (names.length === 1) {
		if (names[0] === UNDEFINED) return undefined;
		if (names[0] === BYTES && typeof record[BYTES] === "string") return new Uint8Array(Buffer.from(record[BYTES], "base64"));
		if (names[0] === ESCAPED && record[ESCAPED] && typeof record[ESCAPED] === "object") return unpackFields(record[ESCAPED] as Record<string, unknown>);
	}
	return unpackFields(record);
}

function unpackFields(record: Record<string, unknown>): Record<string, unknown> {
	const result: Record<string, unknown> = {};
	for (const [name, item] of Object.entries(record)) result[name] = unpack(item);
	return result;
}

export function encodeClusterValue(value: unknown): Uint8Array {
	return encoder.encode(JSON.stringify(pack(value)));
}

export function decodeClusterValue(body: Uint8Array): unknown {
	return unpack(JSON.parse(decoder.decode(body)));
}

export interface ClusterErrorShape {
	name: string;
	message: string;
	code?: string | number;
	errno?: string | number;
	status?: number;
}

export function describeClusterError(error: unknown): ClusterErrorShape {
	if (!(error instanceof Error)) return { name: "Error", message: String(error) };
	const extra = error as Error & { code?: unknown; errno?: unknown; status?: unknown };
	return {
		name: error.name,
		message: error.message,
		...((typeof extra.code === "string" || typeof extra.code === "number") && { code: extra.code }),
		...((typeof extra.errno === "string" || typeof extra.errno === "number") && { errno: extra.errno }),
		...(typeof extra.status === "number" && { status: extra.status }),
	};
}

export function reviveClusterError(shape: ClusterErrorShape): Error {
	const error = new Error(shape.message) as Error & { code?: unknown; errno?: unknown; status?: unknown };
	error.name = shape.name;
	if (shape.code !== undefined) error.code = shape.code;
	if (shape.errno !== undefined) error.errno = shape.errno;
	if (shape.status !== undefined) error.status = shape.status;
	return error;
}
