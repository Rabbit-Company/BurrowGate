import { Logger } from "../logger.ts";
import { flushBandwidthMetrics } from "./bandwidth-service.ts";
import { stopLegacyClusterMigration } from "../cluster/legacy.ts";
import { clusterRuntime } from "../cluster/runtime.ts";
import { flushStreamMonitoring } from "./stream-monitoring-service.ts";
import { dailyFileLogs } from "./daily-file-log-service.ts";
import { tunnelService } from "./tunnel-service.ts";

let shuttingDown = false;

async function flushPendingMonitoringData(timeoutMs = 3_000): Promise<void> {
	await Promise.race([
		Promise.allSettled([flushStreamMonitoring(), flushBandwidthMetrics(), tunnelService.stop()]),
		new Promise((resolve) => setTimeout(resolve, timeoutMs)),
	]);
}

export const processLifecycle = {
	async gracefulRestart(reason: string, exitCode = 0): Promise<never> {
		if (shuttingDown) {
			await new Promise(() => {});
		}
		shuttingDown = true;
		Logger.warn(`Shutting down (${reason}); flushing pending monitoring data before exit`);
		await flushPendingMonitoringData();
		await dailyFileLogs.flush();
		dailyFileLogs.stop();
		stopLegacyClusterMigration();
		await clusterRuntime.stop().catch(() => undefined);
		process.exit(exitCode);
	},
};
