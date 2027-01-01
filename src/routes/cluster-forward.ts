import type { ClusterUnavailableError } from "../cluster/gate.ts";
import { clusterRuntime } from "../cluster/runtime.ts";
import { jsonResponse } from "../utils/http.ts";

export async function forwardToLeaderIfFollower(request: Request, timeoutMs = 10_000): Promise<Response | null> {
	return await clusterRuntime.forward(request, timeoutMs);
}

export async function tryForwardToLeader(request: Request): Promise<Response | null> {
	const response = await clusterRuntime.forward(request);
	return response && response.status !== 503 ? response : null;
}

export async function clusterUnavailableResponse(response: Response, unavailable: ClusterUnavailableError): Promise<Response> {
	if (response.status < 400 || response.status === 503) return response;
	const body = (await response
		.clone()
		.json()
		.catch(() => null)) as { error?: unknown } | null;
	if (!body || body.error !== unavailable.message) return response;
	return jsonResponse({ error: unavailable.message, code: unavailable.code }, 503);
}
