import { describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { registerAccessRoutes } from "../src/routes/access-routes.ts";
import { registerAdminRoutes } from "../src/routes/admin-routes.ts";
import { registerChallengeRoutes } from "../src/routes/challenge-routes.ts";
import { TlsListenerManager } from "../src/services/tls-listener-service.ts";
import { readFormData, readJsonObject } from "../src/utils/http.ts";

const app = new Web();
registerChallengeRoutes(app);
registerAccessRoutes(app);
registerAdminRoutes(app);

function verifyRequest(body: string): Request {
	return new Request("https://gate.test/_burrowgate/api/challenge/verify", {
		method: "POST",
		headers: { "content-type": "application/json" },
		body,
	});
}

function formPost(path: string): Request {
	return new Request(`https://gate.test${path}`, {
		method: "POST",
		headers: { "content-type": "multipart/form-data" },
		body: "username=admin&password=admin",
	});
}

describe("challenge verification rejects malformed JSON bodies", () => {
	for (const body of ["null", "[]", '"text"', "42", '{"flowId":{"$ne":null}}', '{"flowId":["a"]}', '{"flowId":7}', "{}"]) {
		test(`answers 400 for ${body}`, async () => {
			const response = await app.handle(verifyRequest(body));
			expect(response.status).toBe(400);
		});
	}
});

describe("form endpoints reject bodies that cannot be decoded as forms", () => {
	for (const path of ["/_burrowgate/admin/login", "/_burrowgate/access/login", "/_burrowgate/access/login/enroll", "/_burrowgate/access/login/verify"]) {
		test(`answers 400 on ${path}`, async () => {
			const response = await app.handle(formPost(path));
			expect(response.status).toBe(400);
		});
	}
});

describe("listener rejects requests whose URL cannot be parsed", () => {
	for (const url of ["/", "http://gate.test:99999/", "http://xn--rvarspaket.gate.test/"]) {
		test(`answers 400 for ${url}`, async () => {
			const manager = new TlsListenerManager({} as any, {
				serve() {
					throw new Error("this test never starts a listener");
				},
			});
			try {
				const request = { url, headers: new Headers() } as unknown as Request;
				const response = await (manager as any).dispatch(request, {}, "http");
				expect(response.status).toBe(400);
			} finally {
				await manager.stop();
			}
		});
	}
});

describe("readJsonObject accepts only JSON objects", () => {
	for (const body of ["null", "[]", '"text"', "42", "true", "{", ""]) {
		test(`returns null for ${JSON.stringify(body)}`, async () => {
			expect(await readJsonObject(new Request("https://gate.test/", { method: "POST", body }))).toBeNull();
		});
	}

	test("returns the parsed object", async () => {
		expect(await readJsonObject(new Request("https://gate.test/", { method: "POST", body: '{"code":"123456"}' }))).toEqual({ code: "123456" });
	});
});

describe("small-body readers refuse oversized bodies", () => {
	const oversized = `{"code":"${"x".repeat(70_000)}"}`;

	test("rejects a JSON body over the limit", async () => {
		expect(await readJsonObject(new Request("https://gate.test/", { method: "POST", body: oversized }))).toBeNull();
	});

	test("rejects an over-limit body that arrives without a content length", async () => {
		const encoded = new TextEncoder().encode(oversized);
		const stream = new ReadableStream<Uint8Array>({
			start(controller) {
				for (let offset = 0; offset < encoded.byteLength; offset += 8_192) controller.enqueue(encoded.subarray(offset, offset + 8_192));
				controller.close();
			},
		});
		expect(await readJsonObject(new Request("https://gate.test/", { method: "POST", body: stream }))).toBeNull();
	});

	test("rejects a form body over the limit", async () => {
		const request = new Request("https://gate.test/", {
			method: "POST",
			headers: { "content-type": "application/x-www-form-urlencoded" },
			body: `username=${"a".repeat(70_000)}`,
		});
		expect(await readFormData(request)).toBeNull();
	});

	test("still parses url-encoded and multipart forms", async () => {
		const encoded = await readFormData(
			new Request("https://gate.test/", {
				method: "POST",
				headers: { "content-type": "application/x-www-form-urlencoded" },
				body: "username=admin&password=p%40ss",
			}),
		);
		expect(encoded?.get("password")).toBe("p@ss");
		const multipartBody = new FormData();
		multipartBody.set("code", "123456");
		const multipart = await readFormData(new Request("https://gate.test/", { method: "POST", body: multipartBody }));
		expect(multipart?.get("code")).toBe("123456");
	});
});
