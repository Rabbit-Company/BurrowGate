import { db } from "../../src/db/client.ts";

/** A port that is free on this machine and not already claimed by a stream saved earlier in the shared test database. */
export async function unusedStreamPort(hostname = "127.0.0.1"): Promise<number> {
	for (let attempt = 0; attempt < 50; attempt++) {
		const probe = Bun.listen({ hostname, port: 0, socket: { data() {} } });
		const port = probe.port;
		probe.stop(true);
		const claimed = (await db`SELECT stream_id FROM stream_bindings WHERE incoming_port=${port} LIMIT 1`) as unknown[];
		if (claimed.length === 0) return port;
	}
	throw new Error("No unused stream port found");
}
