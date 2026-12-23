import { describe, expect, test } from "bun:test";
import { safeReturnPath } from "../src/utils/http.ts";

describe("safeReturnPath", () => {
	test("keeps same-origin paths", () => {
		for (const value of ["/", "/app", "/app/page?x=1&y=2#top", "/%5Cnot-a-slash", "/a//b"]) expect(safeReturnPath(value)).toBe(value);
	});

	test("rejects anything a browser could resolve to another origin", () => {
		for (const value of [
			"//evil.example",
			"/\\evil.example",
			"/\\/evil.example",
			"\\\\evil.example",
			"/\t/evil.example",
			"/\n/evil.example",
			"/\r/evil.example",
			"/\u0000/evil.example",
			"https://evil.example",
			"evil.example",
			"",
			null,
			undefined,
		])
			expect(safeReturnPath(value)).toBe("/");
	});

	test("every kept value resolves to the requesting origin", () => {
		const origin = "https://site.example";
		for (const value of ["/\\evil.example", "/\t/evil.example", "/ok", "//evil.example"]) expect(new URL(safeReturnPath(value), origin).origin).toBe(origin);
	});
});
