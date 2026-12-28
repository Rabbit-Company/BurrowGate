import {
	WebAuthn,
	WebAuthnError,
	type AuthenticationResponseJSON,
	type CreationOptionsJSON,
	type RegistrationResponseJSON,
	type RequestOptionsJSON,
	type Transport,
} from "@rabbit-company/webauthn";
import type { WebauthnDeviceType } from "../types.ts";
import { sha256Hex } from "../utils/crypto.ts";

const RP_NAME = "BurrowGate";
const KNOWN_TRANSPORTS = new Set<string>(["usb", "nfc", "ble", "smart-card", "hybrid", "internal"]);

export interface WebauthnCredentialRef {
	credentialId: string;
	transports: string[];
}

export interface StoredWebauthnCredential extends WebauthnCredentialRef {
	publicKey: string;
	signCount: number;
}

export interface VerifiedWebauthnRegistration {
	credentialId: string;
	credentialIdHash: string;
	publicKey: string;
	signCount: number;
	transports: string[];
	aaguid: string;
	deviceType: WebauthnDeviceType;
	backedUp: boolean;
}

function relyingParty(rpID: string, origin = `https://${rpID}`): WebAuthn {
	return new WebAuthn({ rpId: rpID, rpName: RP_NAME, origins: [origin] });
}

function isBase64Url(value: string): boolean {
	return value.length > 0 && value.length % 4 !== 1 && /^[A-Za-z0-9_-]+$/u.test(value);
}

function descriptors(credentials: WebauthnCredentialRef[]): { id: string; transports: Transport[] }[] {
	return credentials
		.filter((credential) => isBase64Url(credential.credentialId))
		.map((credential) => ({
			id: credential.credentialId,
			transports: credential.transports.filter((transport): transport is Transport => KNOWN_TRANSPORTS.has(transport)),
		}));
}

function failure(error: unknown, fallback: string): Error {
	return error instanceof WebAuthnError ? new Error(`${fallback}: ${error.message}`) : error instanceof Error ? error : new Error(fallback);
}

export async function buildRegistrationOptions(params: {
	rpID: string;
	userId: string;
	username: string;
	excludeCredentials: WebauthnCredentialRef[];
}): Promise<CreationOptionsJSON> {
	return relyingParty(params.rpID).registrationOptions({
		user: { id: new TextEncoder().encode(params.userId), name: params.username },
		excludeCredentials: descriptors(params.excludeCredentials),
		residentKey: "discouraged",
		userVerification: "discouraged",
	}).options;
}

export async function verifyRegistration(params: {
	response: RegistrationResponseJSON;
	expectedChallenge: string;
	expectedOrigin: string;
	expectedRPID: string;
}): Promise<VerifiedWebauthnRegistration> {
	try {
		const credential = await relyingParty(params.expectedRPID, params.expectedOrigin).verifyRegistration(params.response, {
			challenge: params.expectedChallenge,
			userVerification: "discouraged",
		});
		return {
			credentialId: credential.id,
			credentialIdHash: await sha256Hex(credential.id),
			publicKey: credential.publicKey,
			signCount: credential.signCount,
			transports: credential.transports,
			aaguid: credential.aaguid,
			deviceType: credential.backupEligible ? "multiDevice" : "singleDevice",
			backedUp: credential.backedUp,
		};
	} catch (error) {
		throw failure(error, "Security key registration could not be verified");
	}
}

export async function buildAuthenticationOptions(params: { rpID: string; allowCredentials: WebauthnCredentialRef[] }): Promise<RequestOptionsJSON> {
	return relyingParty(params.rpID).authenticationOptions({
		allowCredentials: descriptors(params.allowCredentials),
		userVerification: "discouraged",
	}).options;
}

export async function verifyAuthentication(params: {
	response: AuthenticationResponseJSON;
	expectedChallenge: string;
	expectedOrigin: string;
	expectedRPID: string;
	credential: StoredWebauthnCredential;
}): Promise<{ newCounter: number }> {
	try {
		const result = await relyingParty(params.expectedRPID, params.expectedOrigin).verifyAuthentication(params.response, {
			challenge: params.expectedChallenge,
			credential: { id: params.credential.credentialId, publicKey: params.credential.publicKey, signCount: params.credential.signCount },
			userVerification: "discouraged",
		});
		return { newCounter: result.signCount };
	} catch (error) {
		throw failure(error, "Security key verification failed");
	}
}
