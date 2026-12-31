import { describe, expect, test } from "bun:test";
import { cidrContains, parseCidr } from "../src/utils/ip.ts";

describe("CIDR matching", () => {
	test("matches IPv4", () => {
		expect(cidrContains("192.168.1.0/24", "192.168.1.25")).toBe(true);
		expect(cidrContains("192.168.1.0/24", "192.168.2.1")).toBe(false);
	});
	test("matches IPv6", () => {
		expect(cidrContains("2001:db8::/32", "2001:db8:1::5")).toBe(true);
		expect(cidrContains("2001:db8::/32", "2001:db9::1")).toBe(false);
	});
});

describe("CIDR parsing", () => {
	test("accepts an address with or without a decimal prefix length", () => {
		expect(parseCidr("192.168.1.7")).toMatchObject({ version: 4, prefix: 32 });
		expect(parseCidr(" 192.168.1.7/24 ")).toMatchObject({ version: 4, prefix: 24 });
		expect(parseCidr("10.0.0.0/08")).toMatchObject({ version: 4, prefix: 8 });
		expect(parseCidr("0.0.0.0/0")).toMatchObject({ version: 4, prefix: 0 });
		expect(parseCidr("2001:db8::/32")).toMatchObject({ version: 6, prefix: 32 });
		expect(parseCidr("2001:db8::1/128")).toMatchObject({ version: 6, prefix: 128 });
	});

	test("rejects a missing, non-decimal or out-of-range prefix length", () => {
		for (const input of [
			"1.2.3.4/",
			"2001:db8::/",
			"8.8.8.8/0x10",
			"8.8.8.8/1e1",
			"8.8.8.8/ 8",
			"8.8.8.8/8.0",
			"8.8.8.8/+8",
			"8.8.8.8/-1",
			"8.8.8.8/33",
			"2001:db8::/129",
		]) {
			expect(parseCidr(input), input).toBeNull();
		}
	});

	test("rejects anything after the prefix length", () => {
		for (const input of ["8.8.8.8/32/extra", "8.8.8.8/32/", "8.8.8.8/32\n8.8.4.4/32", "8.8.8.8/32 }"]) {
			expect(parseCidr(input), JSON.stringify(input)).toBeNull();
		}
	});

	test("a rule with a dangling slash no longer matches every address", () => {
		expect(cidrContains("1.2.3.4/", "9.9.9.9")).toBe(false);
		expect(cidrContains("1.2.3.4/", "1.2.3.4")).toBe(false);
	});
});
