import { AsyncLocalStorage } from "node:async_hooks";

const requestScope = new AsyncLocalStorage<{ unavailable: ClusterUnavailableError | null }>();

export class ClusterUnavailableError extends Error {
	readonly code: string;

	constructor(message: string, code = "cluster_unavailable") {
		super(message);
		this.name = "ClusterUnavailableError";
		this.code = code;
		const scope = requestScope.getStore();
		if (scope) scope.unavailable ??= this;
	}
}

export async function watchClusterUnavailable<T>(run: () => Promise<T>): Promise<{ result: T; unavailable: ClusterUnavailableError | null }> {
	const scope: { unavailable: ClusterUnavailableError | null } = { unavailable: null };
	const result = await requestScope.run(scope, run);
	return { result, unavailable: scope.unavailable };
}

export interface ClusterGate {
	write(method: string, args: unknown[], run: () => Promise<unknown>): Promise<unknown>;
	note(entityType: string, entityId: string): void;
	leads(): boolean;
}

export const CLUSTER_WRITE_METHODS = new Set<string>();

let gate: ClusterGate | null = null;

export function installClusterGate(next: ClusterGate | null): void {
	gate = next;
}

export function clusterGateInstalled(): boolean {
	return gate !== null;
}

export async function clusterWrite(method: string, args: unknown[], run: () => Promise<unknown>): Promise<unknown> {
	return gate ? await gate.write(method, args, run) : await run();
}

export function noteClusterChange(entityType: string, entityId: string): void {
	gate?.note(entityType, entityId);
}

export function clusterLeads(): boolean {
	return gate ? gate.leads() : true;
}
