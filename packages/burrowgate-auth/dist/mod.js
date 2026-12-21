// src/mod.ts
const BURROWGATE_SESSION_ASSERTION_HEADER = "x-burrowgate-session-assertion";

class BurrowGateError extends Error {
  status;
  originalError;
  constructor(message, status, originalError) {
    super(message);
    this.name = "BurrowGateError";
    this.status = status;
    this.originalError = originalError;
  }
}

class BurrowGateAuthenticationError extends BurrowGateError {
  constructor(message = "A valid BurrowGate session assertion is required") {
    super(message, 401);
    this.name = "BurrowGateAuthenticationError";
  }
}
function resolveFetch(fetchImplementation) {
  if (fetchImplementation)
    return fetchImplementation;
  if (typeof globalThis.fetch !== "function")
    throw new TypeError("A fetch implementation is required");
  return globalThis.fetch.bind(globalThis);
}
function required(value, label) {
  const normalized = value.trim();
  if (!normalized)
    throw new TypeError(`${label} is required`);
  return normalized;
}
function validSession(value) {
  if (!value || typeof value !== "object")
    return false;
  const session = value;
  return session.active === true && typeof session.siteId === "string" && typeof session.sessionId === "string" && typeof session.authenticatedAt === "number" && typeof session.expiresAt === "number" && typeof session.assertionExpiresAt === "number" && Boolean(session.user) && typeof session.user?.id === "string" && typeof session.user?.username === "string";
}
function sessionAssertionFromRequest(request, headerName = BURROWGATE_SESSION_ASSERTION_HEADER) {
  return request.headers.get(headerName)?.trim() || null;
}
function sessionAssertionFromHeaders(headers, headerName = BURROWGATE_SESSION_ASSERTION_HEADER) {
  const getter = headers.get;
  if (typeof getter === "function")
    return getter.call(headers, headerName)?.trim() || null;
  const record = headers;
  const value = record[headerName.toLowerCase()] ?? record[headerName];
  return (Array.isArray(value) ? value[0] : value)?.trim() || null;
}
function copySession(session) {
  return { ...session, user: { ...session.user } };
}

class BurrowGateClient {
  baseUrl;
  siteId;
  verificationToken;
  timeoutMs;
  cacheTtlMs;
  maxCacheEntries;
  fetchImplementation;
  cache = new Map;
  inFlight = new Map;
  lastCachePruneAt = 0;
  constructor(options) {
    this.baseUrl = new URL(options.baseUrl);
    if (!["http:", "https:"].includes(this.baseUrl.protocol))
      throw new TypeError("baseUrl must use HTTP or HTTPS");
    this.siteId = required(options.siteId, "siteId");
    this.verificationToken = required(options.verificationToken, "verificationToken");
    this.timeoutMs = options.timeoutMs ?? 5000;
    if (!Number.isFinite(this.timeoutMs) || this.timeoutMs <= 0)
      throw new TypeError("timeoutMs must be a positive number");
    this.cacheTtlMs = options.cacheTtlMs ?? 5000;
    if (!Number.isFinite(this.cacheTtlMs) || this.cacheTtlMs < 0)
      throw new TypeError("cacheTtlMs must be zero or a positive number");
    this.maxCacheEntries = options.maxCacheEntries ?? 1e4;
    if (!Number.isInteger(this.maxCacheEntries) || this.maxCacheEntries <= 0)
      throw new TypeError("maxCacheEntries must be a positive integer");
    this.fetchImplementation = resolveFetch(options.fetch);
  }
  async introspect(sessionAssertion) {
    const token = required(sessionAssertion, "sessionAssertion");
    const now = Date.now();
    const cached = this.cache.get(token);
    if (cached) {
      if (cached.expiresAt > now) {
        this.cache.delete(token);
        this.cache.set(token, cached);
        return copySession(cached.session);
      }
      this.cache.delete(token);
    }
    const pending = this.inFlight.get(token);
    if (pending) {
      const session = await pending;
      return session ? copySession(session) : null;
    }
    const request = this.requestIntrospection(token);
    this.inFlight.set(token, request);
    try {
      const session = await request;
      if (session)
        this.storeCachedSession(token, session);
      return session ? copySession(session) : null;
    } finally {
      if (this.inFlight.get(token) === request)
        this.inFlight.delete(token);
    }
  }
  async requestIntrospection(token) {
    const endpoint = new URL("/_burrowgate/api/access/session/introspect", this.baseUrl);
    const controller = new AbortController;
    const timeout = setTimeout(() => controller.abort(), this.timeoutMs);
    let response;
    try {
      response = await this.fetchImplementation(endpoint, {
        method: "POST",
        headers: {
          authorization: `Bearer ${this.verificationToken}`,
          "content-type": "application/json",
          accept: "application/json",
          "x-burrowgate-site-id": this.siteId
        },
        body: JSON.stringify({ token }),
        signal: controller.signal
      });
    } catch (error) {
      throw new BurrowGateError(error instanceof Error && error.name === "AbortError" ? "BurrowGate introspection timed out" : "BurrowGate introspection failed", undefined, error);
    } finally {
      clearTimeout(timeout);
    }
    let body;
    try {
      body = await response.json();
    } catch (error) {
      throw new BurrowGateError("BurrowGate returned an invalid introspection response", response.status, error);
    }
    if (!response.ok) {
      const message = body && typeof body === "object" && "error" in body ? String(body.error) : "BurrowGate introspection failed";
      throw new BurrowGateError(message, response.status);
    }
    if (body && typeof body === "object" && body.active === false)
      return null;
    if (!validSession(body) || body.siteId !== this.siteId)
      throw new BurrowGateError("BurrowGate returned an invalid introspection response", response.status);
    return body;
  }
  storeCachedSession(token, session) {
    if (this.cacheTtlMs === 0)
      return;
    const now = Date.now();
    const expiresAt = Math.min(now + this.cacheTtlMs, session.assertionExpiresAt, session.expiresAt);
    if (expiresAt <= now)
      return;
    if (now - this.lastCachePruneAt >= 1000 || this.cache.size >= this.maxCacheEntries)
      this.pruneCache(now);
    while (this.cache.size >= this.maxCacheEntries) {
      const oldest = this.cache.keys().next().value;
      if (oldest === undefined)
        break;
      this.cache.delete(oldest);
    }
    this.cache.set(token, { session: copySession(session), expiresAt });
  }
  pruneCache(now = Date.now()) {
    let removed = 0;
    for (const [token, entry] of this.cache) {
      if (entry.expiresAt > now)
        continue;
      this.cache.delete(token);
      removed += 1;
    }
    this.lastCachePruneAt = now;
    return removed;
  }
  clearCache(sessionAssertion) {
    if (sessionAssertion === undefined)
      this.cache.clear();
    else
      this.cache.delete(sessionAssertion.trim());
  }
  get cacheSize() {
    this.pruneCache();
    return this.cache.size;
  }
  async authenticate(request, headerName = BURROWGATE_SESSION_ASSERTION_HEADER) {
    const assertion = sessionAssertionFromRequest(request, headerName);
    return assertion ? await this.introspect(assertion) : null;
  }
  async authenticateHeaders(headers, headerName = BURROWGATE_SESSION_ASSERTION_HEADER) {
    const assertion = sessionAssertionFromHeaders(headers, headerName);
    return assertion ? await this.introspect(assertion) : null;
  }
  async requireSession(request, headerName = BURROWGATE_SESSION_ASSERTION_HEADER) {
    const session = await this.authenticate(request, headerName);
    if (!session)
      throw new BurrowGateAuthenticationError;
    return session;
  }
}
const ORIGIN_HEADER_SESSION_ID = "x-burrowgate-session-id";
const ORIGIN_HEADER_CLIENT_IP = "x-burrowgate-client-ip";
const ORIGIN_HEADER_COUNTRY = "x-burrowgate-country";
const ORIGIN_HEADER_TIMESTAMP = "x-burrowgate-timestamp";
const ORIGIN_HEADER_SIGNATURE = "x-burrowgate-signature";
const ORIGIN_HEADER_VERIFIED = "x-burrowgate-verified";
const ORIGIN_HEADER_ACCESS_MODE = "x-burrowgate-access-mode";
const ORIGIN_HEADER_AUTHENTICATED_USER = "x-burrowgate-authenticated-user";
const ORIGIN_HEADER_IDENTITY_SIGNATURE = "x-burrowgate-identity-signature";
const textEncoder = new TextEncoder;
function hexToBytes(hex) {
  if (hex.length % 2 !== 0 || !/^[0-9a-f]*$/iu.test(hex))
    return null;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0;i < bytes.length; i++)
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}
async function verifyHmacSha256Hex(secret, value, signatureHex) {
  const signatureBytes = hexToBytes(signatureHex);
  if (!signatureBytes)
    return false;
  const key = await crypto.subtle.importKey("raw", textEncoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  return await crypto.subtle.verify("HMAC", key, signatureBytes, textEncoder.encode(value));
}
async function verifyOriginRequest(request, originSigningSecret, options = {}) {
  const secret = required(originSigningSecret, "originSigningSecret");
  const maxAgeSeconds = options.maxAgeSeconds ?? 60;
  if (!Number.isFinite(maxAgeSeconds) || maxAgeSeconds < 0)
    throw new TypeError("maxAgeSeconds must be zero or a positive number");
  const sessionId = request.headers.get(ORIGIN_HEADER_SESSION_ID);
  const clientIp = request.headers.get(ORIGIN_HEADER_CLIENT_IP);
  const country = request.headers.get(ORIGIN_HEADER_COUNTRY);
  const timestampHeader = request.headers.get(ORIGIN_HEADER_TIMESTAMP);
  const signature = request.headers.get(ORIGIN_HEADER_SIGNATURE);
  if (!sessionId || !clientIp || !country || !timestampHeader || !signature)
    return { valid: false, reason: "missing-headers" };
  const timestamp = Number(timestampHeader);
  if (!Number.isInteger(timestamp))
    return { valid: false, reason: "missing-headers" };
  if (maxAgeSeconds > 0 && Math.abs(Math.floor(Date.now() / 1000) - timestamp) > maxAgeSeconds) {
    return { valid: false, reason: "stale-timestamp" };
  }
  const url = new URL(request.url);
  const pathAndQuery = url.pathname + url.search;
  const canonical = [request.method, pathAndQuery, sessionId, clientIp, country, timestampHeader].join(`
`);
  if (!await verifyHmacSha256Hex(secret, canonical, signature))
    return { valid: false, reason: "invalid-signature" };
  const authenticatedUserHeader = request.headers.get(ORIGIN_HEADER_AUTHENTICATED_USER);
  const identitySignature = request.headers.get(ORIGIN_HEADER_IDENTITY_SIGNATURE);
  let authenticatedUser = null;
  if (authenticatedUserHeader || identitySignature) {
    if (!authenticatedUserHeader || !identitySignature)
      return { valid: false, reason: "invalid-identity-signature" };
    const identityCanonical = [request.method, pathAndQuery, sessionId, clientIp, country, timestampHeader, authenticatedUserHeader].join(`
`);
    if (!await verifyHmacSha256Hex(secret, identityCanonical, identitySignature))
      return { valid: false, reason: "invalid-identity-signature" };
    authenticatedUser = authenticatedUserHeader;
  }
  return {
    valid: true,
    sessionId,
    clientIp,
    country,
    timestamp,
    accessMode: request.headers.get(ORIGIN_HEADER_ACCESS_MODE),
    verified: request.headers.get(ORIGIN_HEADER_VERIFIED) === "true",
    authenticatedUser
  };
}
const BURROWGATE_ORIGIN_USER_HEADER = "x-burrowgate-origin-user";
const BURROWGATE_ORIGIN_USER_SIGNATURE_HEADER = "x-burrowgate-origin-user-signature";
const ORIGIN_USERNAME_PATTERN = /^[^\u0000-\u001f\u007f]{1,255}$/u;
async function hmacSha256Hex(secret, value) {
  const key = await crypto.subtle.importKey("raw", textEncoder.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const signature = new Uint8Array(await crypto.subtle.sign("HMAC", key, textEncoder.encode(value)));
  return Array.from(signature, (byte) => byte.toString(16).padStart(2, "0")).join("");
}
async function signOriginUser(request, originSigningSecret, username) {
  const secret = required(originSigningSecret, "originSigningSecret");
  if (typeof username !== "string" || !ORIGIN_USERNAME_PATTERN.test(username)) {
    throw new TypeError("username must be 1 to 255 characters without control characters");
  }
  const requestSignature = request.headers.get(ORIGIN_HEADER_SIGNATURE);
  if (!requestSignature)
    return null;
  return {
    [BURROWGATE_ORIGIN_USER_HEADER]: username,
    [BURROWGATE_ORIGIN_USER_SIGNATURE_HEADER]: await hmacSha256Hex(secret, [requestSignature, username].join(`
`))
  };
}
async function createBrowserSessionAssertion(baseUrl, fetchImplementation) {
  const browserOrigin = globalThis.location?.origin;
  const resolvedBaseUrl = baseUrl ?? browserOrigin;
  if (!resolvedBaseUrl)
    throw new TypeError("baseUrl is required outside a browser");
  const response = await resolveFetch(fetchImplementation)(new URL("/_burrowgate/access/session-token", resolvedBaseUrl), {
    method: "POST",
    credentials: "include",
    headers: { accept: "application/json" }
  });
  let body;
  try {
    body = await response.json();
  } catch (error) {
    throw new BurrowGateError("BurrowGate returned an invalid session assertion response", response.status, error);
  }
  if (!response.ok)
    throw new BurrowGateError(body.error ? String(body.error) : "Unable to create a BurrowGate session assertion", response.status);
  if (!body.token || typeof body.expiresAt !== "number" || !body.user?.id || !body.user.username) {
    throw new BurrowGateError("BurrowGate returned an invalid session assertion response", response.status);
  }
  return body;
}
function copyAssertion(assertion) {
  return { ...assertion, user: { ...assertion.user } };
}

class BrowserSessionAssertionClient {
  baseUrl;
  apiBaseUrl;
  refreshAheadMs;
  retryDelayMs;
  fetchImplementation;
  onUpdate;
  onError;
  assertion = null;
  refreshPromise = null;
  refreshTimer = null;
  running = false;
  generation = 0;
  constructor(options = {}) {
    const browserOrigin = globalThis.location?.origin;
    const resolvedBaseUrl = options.baseUrl ?? browserOrigin;
    if (!resolvedBaseUrl)
      throw new TypeError("baseUrl is required outside a browser");
    this.baseUrl = new URL(resolvedBaseUrl);
    if (!["http:", "https:"].includes(this.baseUrl.protocol))
      throw new TypeError("baseUrl must use HTTP or HTTPS");
    this.apiBaseUrl = new URL(options.apiBaseUrl ?? this.baseUrl);
    if (!["http:", "https:"].includes(this.apiBaseUrl.protocol))
      throw new TypeError("apiBaseUrl must use HTTP or HTTPS");
    if (!this.apiBaseUrl.pathname.endsWith("/"))
      this.apiBaseUrl.pathname += "/";
    this.refreshAheadMs = options.refreshAheadMs ?? 30000;
    if (!Number.isFinite(this.refreshAheadMs) || this.refreshAheadMs < 0)
      throw new TypeError("refreshAheadMs must be zero or a positive number");
    this.retryDelayMs = options.retryDelayMs ?? 5000;
    if (!Number.isFinite(this.retryDelayMs) || this.retryDelayMs <= 0)
      throw new TypeError("retryDelayMs must be a positive number");
    this.fetchImplementation = resolveFetch(options.fetch);
    this.onUpdate = options.onUpdate;
    this.onError = options.onError;
    if (options.autoStart !== false)
      this.start();
  }
  get currentAssertion() {
    if (!this.assertion || this.assertion.expiresAt <= Date.now())
      return null;
    return copyAssertion(this.assertion);
  }
  get token() {
    return this.currentAssertion?.token ?? null;
  }
  get isRunning() {
    return this.running;
  }
  start() {
    if (this.running)
      return;
    this.running = true;
    this.runBackgroundRefresh();
  }
  stop() {
    this.running = false;
    if (this.refreshTimer !== null)
      clearTimeout(this.refreshTimer);
    this.refreshTimer = null;
  }
  async getAssertion() {
    const current = this.currentAssertion;
    return current ?? await this.refresh();
  }
  async getToken() {
    return (await this.getAssertion()).token;
  }
  async fetch(input, init) {
    const target = new URL(input instanceof Request ? input.url : input, this.apiBaseUrl);
    if (target.origin !== this.apiBaseUrl.origin) {
      throw new TypeError(`Refusing to send a BurrowGate assertion outside ${this.apiBaseUrl.origin}`);
    }
    const token = await this.getToken();
    const headers = new Headers(init?.headers ?? (input instanceof Request ? input.headers : undefined));
    headers.set(BURROWGATE_SESSION_ASSERTION_HEADER, token);
    return await this.fetchImplementation(input instanceof Request ? input : target, { ...init, headers });
  }
  async logout() {
    this.stop();
    this.clear();
    const response = await this.fetchImplementation(new URL("/_burrowgate/access/logout", this.baseUrl), {
      method: "POST",
      credentials: "include",
      headers: { accept: "application/json" }
    });
    if (response.ok)
      return;
    let message = "Unable to log out of BurrowGate";
    try {
      const body = await response.json();
      if (body.error)
        message = String(body.error);
    } catch {}
    throw new BurrowGateError(message, response.status);
  }
  async refresh() {
    if (this.refreshPromise)
      return copyAssertion(await this.refreshPromise);
    const generation = this.generation;
    const request = createBrowserSessionAssertion(this.baseUrl, this.fetchImplementation).then((assertion) => {
      if (generation !== this.generation)
        throw new BurrowGateAuthenticationError("The BurrowGate assertion request was cancelled");
      if (assertion.expiresAt <= Date.now())
        throw new BurrowGateError("BurrowGate returned an already expired session assertion");
      this.assertion = copyAssertion(assertion);
      this.onUpdate?.(copyAssertion(assertion));
      if (this.running)
        this.scheduleRefresh(assertion.expiresAt);
      return assertion;
    });
    this.refreshPromise = request;
    try {
      return copyAssertion(await request);
    } finally {
      if (this.refreshPromise === request)
        this.refreshPromise = null;
    }
  }
  clear() {
    this.generation += 1;
    this.assertion = null;
    this.refreshPromise = null;
    if (this.refreshTimer !== null)
      clearTimeout(this.refreshTimer);
    this.refreshTimer = null;
    if (this.running)
      this.runBackgroundRefresh();
  }
  scheduleRefresh(expiresAt) {
    if (!this.running)
      return;
    if (this.refreshTimer !== null)
      clearTimeout(this.refreshTimer);
    const remaining = Math.max(0, expiresAt - Date.now());
    const effectiveRefreshAhead = Math.min(this.refreshAheadMs, Math.max(1000, remaining * 0.2));
    const delay = Math.max(1000, remaining - effectiveRefreshAhead);
    this.refreshTimer = setTimeout(() => this.runBackgroundRefresh(), delay);
  }
  scheduleRetry() {
    if (!this.running)
      return;
    if (this.refreshTimer !== null)
      clearTimeout(this.refreshTimer);
    this.refreshTimer = setTimeout(() => this.runBackgroundRefresh(), this.retryDelayMs);
  }
  runBackgroundRefresh() {
    if (!this.running)
      return;
    this.refreshTimer = null;
    this.refresh().catch((error) => {
      if (!this.running)
        return;
      this.onError?.(error);
      this.scheduleRetry();
    });
  }
}
export {
  BURROWGATE_ORIGIN_USER_HEADER,
  BURROWGATE_ORIGIN_USER_SIGNATURE_HEADER,
  BURROWGATE_SESSION_ASSERTION_HEADER,
  BrowserSessionAssertionClient,
  BurrowGateAuthenticationError,
  BurrowGateClient,
  BurrowGateError,
  createBrowserSessionAssertion,
  sessionAssertionFromHeaders,
  sessionAssertionFromRequest,
  signOriginUser,
  verifyOriginRequest
};

//# debugId=95422C6ACDE68D2564756E2164756E21
//# sourceMappingURL=mod.js.map
