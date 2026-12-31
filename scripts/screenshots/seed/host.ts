import { repository } from "../../../src/db/repository.ts";
import type { Random } from "./random.ts";

const MINUTE = 60_000;
const GIB = 1024 ** 3;

export async function seedHostMetrics(random: Random, targets: readonly string[], now: number): Promise<number> {
	const end = Math.floor(now / MINUTE) * MINUTE;
	let samples = 0;
	let memory = 5.2;
	for (let minutesAgo = 31 * 24 * 60; minutesAgo >= 0; minutesAgo -= minutesAgo > 30 * 60 ? 5 : 1) {
		const bucket = end - minutesAgo * MINUTE;
		const date = new Date(bucket);
		const hour = date.getHours() + date.getMinutes() / 60;
		const hoursAgo = minutesAgo / 60;
		const load = 0.35 + 0.65 * Math.max(0, Math.sin(((hour - 6.5) / 24) * Math.PI * 2));
		const attack = hoursAgo >= 9 && hoursAgo < 10 ? 2.4 : 1;
		const backup = hour >= 3 && hour < 3.4;
		memory = Math.min(11.5, Math.max(4.4, memory + random.between(-0.05, 0.052)));
		await repository.addSystemMetricSample(bucket, {
			cpuPct: Math.min(96, (6 + 21 * load) * attack * random.between(0.8, 1.25) + (backup ? 38 : 0)),
			memoryUsedBytes: (memory + load * 1.1) * GIB,
			memoryTotalBytes: 16 * GIB,
			diskUsedBytes: (92 - minutesAgo / ((31 * 24 * 60) / 6.5)) * GIB,
			diskTotalBytes: 240 * GIB,
			networkRxBps: (2.4e6 + 9e6 * load) * attack * random.between(0.7, 1.3),
			networkTxBps: (9e6 + 46e6 * load) * random.between(0.7, 1.3) + (backup ? 160e6 : 0),
		});
		samples++;
		for (const [index, target] of targets.entries()) {
			const outage = hoursAgo >= 52 && hoursAgo < 52.2;
			const timedOut = random.chance(outage ? 0.9 : 0.004);
			await repository.addConnectivityPingResult(target, bucket, {
				timedOut,
				latencyMs: timedOut ? null : 7 + index * 5 + random.between(0, 4) + (random.chance(0.02) ? random.between(8, 40) : 0),
			});
		}
	}
	return samples;
}
