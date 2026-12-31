import { afterEach, describe, expect, test } from "bun:test";
import { Web } from "@rabbit-company/web";
import { repository } from "../src/db/repository.ts";
import { registerStreamAdminRoutes } from "../src/routes/stream-admin-routes.ts";
import { createAdminUser } from "../src/services/admin-user-service.ts";
import { generateClientCertificate } from "../src/services/origin-mtls-service.ts";
import { encryptSecret } from "../src/services/secret-encryption-service.ts";
import { createAdminSession } from "../src/services/session-service.ts";
import { createSite } from "../src/services/site-service.ts";
import { streamProxyManager } from "../src/services/stream-proxy-service.ts";
import { randomId } from "../src/utils/crypto.ts";
import { unusedStreamPort } from "./helpers/stream-port.ts";

const app = new Web();
registerStreamAdminRoutes(app);

const createdStreamIds = new Set<string>();

afterEach(async () => {
	for (const streamId of createdStreamIds) {
		await streamProxyManager.remove(streamId);
		await repository.deleteStream(streamId);
	}
	createdStreamIds.clear();
});

async function account(role: "administrator" | "member") {
	const user = await createAdminUser({ username: `stream-cert-${crypto.randomUUID()}`, password: "password123", role }, "test-suite");
	const { cookie } = await createAdminSession(new Request("http://admin.test/"), user.username, user.id);
	return { id: user.id, cookie: cookie.split(";")[0]! };
}

async function siteWithCertificate(name: string) {
	const host = `${name}-${crypto.randomUUID()}.test`;
	const { site } = await createSite({ name, publicHost: host, originUrl: "http://origin.test" });
	const pair = await generateClientCertificate(host);
	const now = Date.now();
	const id = randomId("cert");
	await repository.saveCertificate({
		id,
		site_id: site.id,
		source: "uploaded",
		status: "active",
		primary_domain: host,
		alternative_names_json: JSON.stringify([host]),
		certificate_pem: pair.certificatePem,
		encrypted_private_key: await encryptSecret(pair.privateKeyPem),
		issuer: "Test CA",
		serial_number: "01",
		valid_from: now,
		expires_at: now + 86_400_000,
		next_renewal_at: null,
		last_attempt_at: null,
		last_error: null,
		created_at: now,
		updated_at: now,
	});
	return { siteId: site.id, certificateId: id };
}

function request(path: string, cookie: string, method = "GET", body?: unknown): Request {
	const headers: Record<string, string> = { cookie };
	if (method !== "GET") headers["x-burrowgate-admin"] = "1";
	if (body !== undefined) headers["content-type"] = "application/json";
	return new Request(`http://admin.test/_burrowgate/api/admin/streams${path}`, {
		method,
		headers,
		body: body === undefined ? undefined : JSON.stringify(body),
	});
}

async function createStream(cookie: string) {
	const incomingPort = await unusedStreamPort("0.0.0.0");
	const response = await app.handle(request("", cookie, "POST", { name: "Certificate stream", incomingPort, forwardHost: "localhost", forwardPort: 1 }));
	expect(response.status).toBe(201);
	const { stream } = (await response.json()) as { stream: { id: string } };
	createdStreamIds.add(stream.id);
	return { id: stream.id, incomingPort };
}

async function update(cookie: string, stream: { id: string; incomingPort: number }, changes: Record<string, unknown>) {
	return app.handle(
		request(`/${stream.id}`, cookie, "PUT", {
			name: "Certificate stream",
			incomingPort: stream.incomingPort,
			forwardHost: "localhost",
			forwardPort: 1,
			...changes,
		}),
	);
}

async function listedCertificates(cookie: string): Promise<string[]> {
	const response = await app.handle(request("", cookie));
	expect(response.status).toBe(200);
	return ((await response.json()) as { certificates: Array<{ id: string }> }).certificates.map((certificate) => certificate.id);
}

describe("which certificates a stream manager may use", () => {
	test("a member can attach only the certificate of a site they manage", async () => {
		const administrator = await account("administrator");
		const member = await account("member");
		const own = await siteWithCertificate("own");
		const foreign = await siteWithCertificate("foreign");
		const viewed = await siteWithCertificate("viewed");
		const stream = await createStream(administrator.cookie);
		await repository.replaceAdminStreamPermissions(member.id, [{ streamId: stream.id, level: "manager" }]);
		await repository.replaceAdminSitePermissions(member.id, [
			{ siteId: own.siteId, level: "manager" },
			{ siteId: viewed.siteId, level: "viewer" },
		]);

		for (const certificateId of [foreign.certificateId, viewed.certificateId]) {
			const denied = await update(member.cookie, stream, { certificateId });
			expect(denied.status).toBe(403);
			expect((await repository.streamById(stream.id))?.certificate_id).toBeNull();
		}

		const allowed = await update(member.cookie, stream, { certificateId: own.certificateId });
		expect(allowed.status).toBe(200);
		expect((await repository.streamById(stream.id))?.certificate_id).toBe(own.certificateId);
	});

	test("a member is shown only the certificates they may attach, plus the one already in use", async () => {
		const administrator = await account("administrator");
		const member = await account("member");
		const own = await siteWithCertificate("own");
		const foreign = await siteWithCertificate("foreign");
		const stream = await createStream(administrator.cookie);
		await repository.replaceAdminStreamPermissions(member.id, [{ streamId: stream.id, level: "manager" }]);
		await repository.replaceAdminSitePermissions(member.id, [{ siteId: own.siteId, level: "manager" }]);

		const everything = await listedCertificates(administrator.cookie);
		expect(everything).toContain(own.certificateId);
		expect(everything).toContain(foreign.certificateId);

		const before = await listedCertificates(member.cookie);
		expect(before).toContain(own.certificateId);
		expect(before).not.toContain(foreign.certificateId);

		expect((await update(administrator.cookie, stream, { certificateId: foreign.certificateId })).status).toBe(200);
		expect(await listedCertificates(member.cookie)).toContain(foreign.certificateId);

		const unrelatedEdit = await update(member.cookie, stream, { certificateId: foreign.certificateId, maxConnectionsPerIp: 9 });
		expect(unrelatedEdit.status).toBe(200);
		expect((await repository.streamById(stream.id))?.certificate_id).toBe(foreign.certificateId);

		const detached = await update(member.cookie, stream, { certificateId: null });
		expect(detached.status).toBe(200);
		expect((await update(member.cookie, stream, { certificateId: foreign.certificateId })).status).toBe(403);
	});
});
