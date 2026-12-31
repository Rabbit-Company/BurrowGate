import { createBrotliDecompress, createGunzip, createInflate, createInflateRaw, createZstdDecompress } from "node:zlib";

const TEXT_CONTENT_TYPE = /^(text\/|application\/(json|xml|javascript|x-javascript|x-www-form-urlencoded|x-ndjson|ld\+json)$|.*\+(json|xml)$)/u;

export function isTextContentType(contentType: string | null | undefined): boolean {
	if (!contentType) return false;
	const base = contentType.split(";")[0]?.trim().toLowerCase() ?? "";
	return base.length > 0 && TEXT_CONTENT_TYPE.test(base);
}

const ANY_TEXT_CONTENT_TYPE: readonly string[] = ["*"];

function isAllowedContentType(contentType: string | null | undefined, allowedContentTypes: readonly string[]): boolean {
	if (!isTextContentType(contentType)) return false;
	if (allowedContentTypes.includes("*")) return true;
	const base = contentType!.split(";")[0]!.trim().toLowerCase();
	return allowedContentTypes.includes(base);
}

export interface CapturedBody {
	text: string;
	truncated: boolean;
	contentType: string | null;
}

type CompressedFormat = "gzip" | "deflate" | "deflate-raw" | "brotli" | "zstd";
type DecompressionFormat = "identity" | CompressedFormat | "unsupported";

function decompressionFormat(contentEncoding: string | null | undefined): DecompressionFormat {
	const value = contentEncoding?.trim().toLowerCase();
	if (!value || value === "identity") return "identity";
	if (value === "gzip" || value === "x-gzip") return "gzip";
	if (value === "deflate") return "deflate";
	if (value === "br") return "brotli";
	if (value === "zstd") return "zstd";
	return "unsupported";
}

function concatChunks(chunks: Uint8Array[]): Uint8Array {
	const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
	const combined = new Uint8Array(total);
	let offset = 0;
	for (const chunk of chunks) {
		combined.set(chunk, offset);
		offset += chunk.byteLength;
	}
	return combined;
}

export async function captureBufferedBody(
	buffer: Uint8Array,
	contentType: string | null,
	maxBytes: number,
	contentEncoding: string | null = null,
	allowedContentTypes: readonly string[] = ANY_TEXT_CONTENT_TYPE,
): Promise<CapturedBody | null> {
	if (maxBytes <= 0 || !isAllowedContentType(contentType, allowedContentTypes)) return null;
	const format = decompressionFormat(contentEncoding);
	if (format === "unsupported") return null;
	if (format === "identity") {
		const truncated = buffer.byteLength > maxBytes;
		return { text: new TextDecoder().decode(truncated ? buffer.subarray(0, maxBytes) : buffer), truncated, contentType: contentType ?? null };
	}
	const captured = await captureCompressedBuffer(buffer, contentType, maxBytes, format);
	if (captured || format !== "deflate") return captured;
	return await captureCompressedBuffer(buffer, contentType, maxBytes, "deflate-raw");
}

export function tapBodyForCapture(
	body: ReadableStream<Uint8Array> | null,
	contentType: string | null,
	maxBytes: number,
	contentEncoding: string | null = null,
	allowedContentTypes: readonly string[] = ANY_TEXT_CONTENT_TYPE,
): { body: ReadableStream<Uint8Array> | null; captured: Promise<CapturedBody | null> } {
	if (!body || maxBytes <= 0 || !isAllowedContentType(contentType, allowedContentTypes)) {
		return { body, captured: Promise.resolve(null) };
	}
	const format = decompressionFormat(contentEncoding);
	if (format === "unsupported") return { body, captured: Promise.resolve(null) };
	if (format === "identity") return tapIdentityBody(body, contentType, maxBytes);

	const [forwardBranch, captureBranch] = body.tee();
	const capture = createCompressedCapture(contentType, maxBytes, format);
	void pumpIntoCapture(captureBranch.getReader(), capture, maxBytes * 2 + 65_536);
	return { body: forwardBranch, captured: capture.captured };
}

function tapIdentityBody(
	body: ReadableStream<Uint8Array>,
	contentType: string | null,
	maxBytes: number,
): { body: ReadableStream<Uint8Array>; captured: Promise<CapturedBody | null> } {
	let settle: (value: CapturedBody | null) => void;
	const captured = new Promise<CapturedBody | null>((resolve) => {
		settle = resolve;
	});
	let settled = false;
	const chunks: Uint8Array[] = [];
	let received = 0;

	const transformer: Transformer<Uint8Array, Uint8Array> & { cancel(): void } = {
		transform(chunk, controller) {
			if (!settled) {
				const remaining = maxBytes - received;
				if (remaining > 0) {
					const piece = chunk.byteLength > remaining ? chunk.subarray(0, remaining) : chunk;
					chunks.push(piece);
					received += piece.byteLength;
				}
				if (received >= maxBytes) {
					settled = true;
					settle(bufferedCapture(chunks, contentType, true));
				}
			}
			controller.enqueue(chunk);
		},
		flush() {
			if (!settled) {
				settled = true;
				settle(chunks.length > 0 ? bufferedCapture(chunks, contentType, false) : null);
			}
		},
		cancel() {
			if (!settled) {
				settled = true;
				settle(chunks.length > 0 ? bufferedCapture(chunks, contentType, true) : null);
			}
		},
	};
	const tapped = body.pipeThrough(new TransformStream<Uint8Array, Uint8Array>(transformer));
	return { body: tapped, captured };
}

function createDecompressTransform(format: CompressedFormat) {
	switch (format) {
		case "gzip":
			return createGunzip();
		case "brotli":
			return createBrotliDecompress();
		case "zstd":
			return createZstdDecompress();
		case "deflate":
			return createInflate();
		case "deflate-raw":
			return createInflateRaw();
	}
}

interface CompressedCapture {
	captured: Promise<CapturedBody | null>;
	settled(): boolean;
	write(chunk: Uint8Array): Promise<void>;
	end(): void;
	stop(): void;
	abort(): void;
}

interface ChunkReader {
	read(): Promise<{ done: boolean; value?: Uint8Array }>;
	cancel(): Promise<unknown>;
}

async function pumpIntoCapture(reader: ChunkReader, capture: CompressedCapture, inputBudget: number): Promise<void> {
	let consumed = 0;
	try {
		while (!capture.settled()) {
			const { done, value } = await reader.read();
			if (done) {
				capture.end();
				return;
			}
			if (!value || value.byteLength === 0) continue;
			await capture.write(value);
			consumed += value.byteLength;
			if (consumed > inputBudget) capture.stop();
		}
	} catch {
		capture.abort();
	} finally {
		void reader.cancel().catch(() => {});
	}
}

function createCompressedCapture(contentType: string | null, maxBytes: number, format: CompressedFormat, wholeBody = false): CompressedCapture {
	const decompress = createDecompressTransform(format);
	const limit = wholeBody ? maxBytes + 1 : maxBytes;
	const chunks: Uint8Array[] = [];
	let received = 0;
	let settled = false;
	let settle: (value: CapturedBody | null) => void;
	const captured = new Promise<CapturedBody | null>((resolve) => {
		settle = resolve;
	});
	let resumeWriter: (() => void) | null = null;
	const finish = (value: CapturedBody | null) => {
		if (settled) return;
		settled = true;
		settle(value);
		decompress.destroy();
		resumeWriter?.();
	};
	decompress.on("data", (chunk: Uint8Array) => {
		if (settled || chunk.byteLength === 0) return;
		const remaining = limit - received;
		const piece = chunk.byteLength > remaining ? chunk.subarray(0, remaining) : chunk;
		chunks.push(piece);
		received += piece.byteLength;
		if (received >= limit) finish(bufferedCapture(chunks, contentType, true, maxBytes));
	});
	decompress.on("end", () => finish(chunks.length > 0 || wholeBody ? bufferedCapture(chunks, contentType, false) : null));
	decompress.on("error", () => finish(null));
	decompress.on("close", () => finish(null));

	return {
		captured,
		settled: () => settled,
		abort: () => finish(null),
		stop: () => finish(chunks.length > 0 ? bufferedCapture(chunks, contentType, true, maxBytes) : null),
		async write(chunk) {
			if (settled || decompress.write(chunk)) return;
			await new Promise<void>((resolve) => {
				const resume = () => {
					resumeWriter = null;
					decompress.off("drain", resume);
					resolve();
				};
				resumeWriter = resume;
				decompress.once("drain", resume);
			});
		},
		end() {
			if (!settled) decompress.end();
		},
	};
}

async function captureCompressedBuffer(
	buffer: Uint8Array,
	contentType: string | null,
	maxBytes: number,
	format: CompressedFormat,
): Promise<CapturedBody | null> {
	const capture = createCompressedCapture(contentType, maxBytes, format, true);
	await capture.write(buffer);
	capture.end();
	return await capture.captured;
}

function bufferedCapture(chunks: Uint8Array[], contentType: string | null, truncated: boolean, maxBytes = Infinity): CapturedBody {
	const bytes = concatChunks(chunks);
	return { text: new TextDecoder().decode(bytes.byteLength > maxBytes ? bytes.subarray(0, maxBytes) : bytes), truncated, contentType };
}
