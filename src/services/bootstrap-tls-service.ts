import { config } from "../config.ts";
import { Logger } from "../logger.ts";
import { haTlsCertificate } from "./ha-tls-service.ts";

export interface TlsCertificateOption {
	serverName?: string;
	cert: string;
	key: string;
}

export async function bootstrapTlsOption(): Promise<TlsCertificateOption | null> {
	if (!config.bootstrapTls) return null;
	try {
		return await haTlsCertificate();
	} catch (error) {
		Logger.error("Unable to prepare this server's certificate for the dashboard's bootstrap TLS fallback", { error });
		return null;
	}
}
