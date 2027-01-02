import { AsyncLocalStorage } from "node:async_hooks";
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import formbody from "@fastify/formbody";
import rateLimit from "@fastify/rate-limit";
import { errorLogFields, failureWindow } from "@nightmoss-identity/http-kit";
import type {
  FastifyInstance,
  FastifyReply,
  FastifyRequest,
  HTTPMethods,
} from "fastify";
import Provider, {
  type Client,
  type Configuration,
  type Grant,
  type InteractionResults,
  errors,
  interactionPolicy,
} from "oidc-provider";
import { createOidcAdapterFactory } from "./adapter.js";
import {
  authorizationDetailsProblem,
  detailsForResource,
  fetchAuthorizationOptions,
  invalidDetails,
  narrowDetails,
  offeredOptions,
  parseDetails,
  refuseDuplicates,
  refuseEmpty,
  validateDetail,
} from "./authorization-details.js";
import {
  consentPage,
  errorPage,
  loginPage,
  logoutPage,
  recoveryCodesPage,
  selectionKey,
  selectionUnavailablePage,
  type ConsentSelection,
  accountSignInPage,
  secondFactorEnrollmentPage,
  secondFactorPage,
  signedOutPage,
  signInStoppedPage,
  throttledPage,
} from "./html.js";
import {
  DynamicRegistrationError,
  publicClientRedirects,
  registerPublicClient,
} from "./registration.js";
import { DEFAULT_NATIVE_REDIRECT_SCHEMES } from "./redirects.js";
import {
  hashBasicAuthorization,
  hashClientSecret,
  isHashedClientSecret,
  withHashedTokenIds,
} from "./secrets.js";
import { createPublicHttpsFetch } from "./public-fetch.js";
import type {
  AuthorizationDetail,
  IdentityAccountDirectory,
  IdentityOidcAuditEvent,
  IdentityOidcOptions,
  IdentityOidcRuntime,
  IdentityResourceServer,
  OidcArtifact,
  OidcArtifactStore,
} from "./types.js";

/** The subset of oidc-provider's Koa context used by the logout pages. */
interface LogoutContext {
  type: string;
  body: string;
  set(name: string, value: string): void;
  readonly oidc: {
    readonly entities: {
      readonly IdTokenHint?: { readonly payload: Record<string, unknown> };
    };
    readonly session: { readonly accountId?: string };
    readonly params: Record<string, unknown>;
    readonly client?: { readonly clientName?: unknown };
  };
}

interface InteractionDetails {
  readonly uid: string;
  readonly prompt: {
    readonly name: string;
    readonly details: {
      readonly missingOIDCScope?: readonly string[];
      readonly missingOIDCClaims?: readonly string[];
      readonly missingResourceScopes?: Readonly<
        Record<string, readonly string[]>
      >;
    };
  };
  readonly params: {
    readonly client_id: string;
    readonly redirect_uri?: string;
    readonly scope?: string;
    readonly resource?: string | readonly string[];
    readonly authorization_details?: string;
  };
  readonly session?: { readonly accountId?: string };
  readonly grantId?: string;
}

type ProviderWithGrant = Provider & {
  readonly Grant: {
    find(id: string): Promise<Grant | undefined>;
    new (input: { accountId: string; clientId: string }): Grant;
  };
};

type GrantWithDetails = Grant & {
  readonly rar?: readonly AuthorizationDetail[];
  addRar(detail: AuthorizationDetail): void;
};

/** What the authorization details callbacks read from a request. */
interface DetailsContext {
  readonly oidc: {
    readonly params: {
      readonly resource?: string | readonly string[];
      readonly authorization_details?: string;
    };
    readonly result?: { readonly consent?: { readonly grantId?: string } };
    readonly resourceServers?: Readonly<Record<string, unknown>>;
    readonly grant?: GrantWithDetails;
    readonly client: Client;
    readonly session?: { grantIdFor(clientId: string): string | undefined };
    readonly entities: { readonly Grant?: GrantWithDetails };
    readonly provider: ProviderWithGrant;
  };
}

interface OidcContext {
  readonly oidc?: {
    readonly client?: Client & Readonly<Record<string, unknown>>;
    readonly params?: {
      readonly scope?: string;
      readonly resource?: string | readonly string[];
      readonly authorization_details?: string;
    };
  };
}

/** What the session checks read from oidc-provider's current request. */
interface SessionContext {
  readonly oidc?: {
    readonly result?: {
      readonly login?: {
        readonly accountId?: string;
        readonly authenticationVersion?: unknown;
      };
    };
    readonly entities?: {
      readonly Grant?: { readonly clientId?: string; readonly rar?: readonly unknown[] };
    };
  };
}

/** The browser session's grant per client. */
type SessionAuthorizations = Readonly<
  Record<string, Readonly<Record<string, unknown>> & { readonly grantId?: string }>
>;

const hasSelection = (grant: unknown): boolean =>
  ((grant as { readonly rar?: readonly unknown[] } | undefined)?.rar ?? []).length > 0;

interface OidcGrantContext extends OidcContext {
  readonly method?: string;
  readonly oidc?: OidcContext["oidc"] & {
    readonly route?: string;
  };
}

/**
 * A lock per key: holders of the same key run one after another, holders of
 * different keys run concurrently. A key disappears once nothing waits on it.
 */
const keyedLock = () => {
  const tails = new Map<string, Promise<void>>();
  return async (key: string): Promise<() => void> => {
    const previous = tails.get(key) ?? Promise.resolve();
    let open: (() => void) | undefined;
    const tail = previous.then(
      () =>
        new Promise<void>((resolve) => {
          open = resolve;
        }),
    );
    tails.set(key, tail);
    await previous;
    // The executor above runs in a microtask queued before this continuation.
    await Promise.resolve();
    return () => {
      open?.();
      if (tails.get(key) === tail) tails.delete(key);
    };
  };
};

const DAY_SECONDS = 24 * 60 * 60;
const MANAGED_BY_IDENTITY = "identity-management";
const MANAGED_APPLICATION = "identity-application";

/** Client metadata only the Identity administration may set. */
const RESERVED_CLIENT_METADATA = new Set([
  "service_account_id",
  "allowed_resource",
  "managed_by",
  "registered_scopes",
]);

const isUrlClientId = (value: unknown): boolean =>
  typeof value === "string" && /^https?:\/\//iu.test(value);

type ClientRecord = Client & Readonly<Record<string, unknown>>;

/**
 * A confidential machine client created through Identity administration. Only
 * these act as their service account; nothing a client says about itself in a
 * metadata document or registration request can produce this shape.
 */
const managedServiceAccountId = (
  client: ClientRecord | undefined,
): string | undefined => {
  if (client === undefined) return undefined;
  const grantTypes = client.grantTypes ?? [];
  const serviceAccountId = client["service_account_id"];
  return client["managed_by"] === MANAGED_BY_IDENTITY &&
    !isUrlClientId(client.clientId) &&
    grantTypes.length === 1 &&
    grantTypes[0] === "client_credentials" &&
    typeof serviceAccountId === "string"
    ? serviceAccountId
    : undefined;
};

const normalizeOptions = (options: IdentityOidcOptions) => {
  const issuer = new URL(options.issuer);
  if (
    issuer.username !== "" ||
    issuer.password !== "" ||
    issuer.hash !== "" ||
    issuer.search !== ""
  ) {
    throw new TypeError(
      "Identity issuer must not contain credentials, query parameters, or a fragment",
    );
  }
  if (
    issuer.protocol !== "https:" &&
    issuer.hostname !== "localhost" &&
    issuer.hostname !== "127.0.0.1" &&
    issuer.hostname !== "[::1]"
  ) {
    throw new TypeError(
      "Identity issuer must use HTTPS outside loopback development",
    );
  }
  if (
    options.cookieKeys.length < 2 ||
    options.cookieKeys.some((key) => key.length < 32)
  ) {
    throw new TypeError(
      "Identity cookieKeys must contain at least two values of 32 or more characters",
    );
  }
  if (options.interactionCsrfKey.length < 32) {
    throw new TypeError(
      "Identity interactionCsrfKey must contain at least 32 characters",
    );
  }
  const resources = new Map(
    options.resources.map((resource) => [
      resource.resource,
      { ...resource, dynamicClientScopes: resource.dynamicClientScopes ?? [] },
    ]),
  );
  if (resources.size !== options.resources.length || resources.size === 0) {
    throw new TypeError(
      "Identity resources must contain unique resource identifiers",
    );
  }
  for (const resource of resources.values()) {
    const parsed = new URL(resource.resource);
    if (
      parsed.hash !== "" ||
      resource.audience.length === 0 ||
      resource.scopes.length === 0
    ) {
      throw new TypeError("Identity resource server configuration is invalid");
    }
    if (
      resource.dynamicClientScopes.some(
        (scope) => !resource.scopes.includes(scope),
      )
    ) {
      throw new TypeError(
        "Identity dynamicClientScopes must be a subset of the resource scopes",
      );
    }
    const problem =
      resource.authorizationDetails &&
      authorizationDetailsProblem(
        resource.authorizationDetails,
        issuer.protocol === "http:",
      );
    if (problem !== undefined) throw new TypeError(problem);
  }
  const unusedDynamicClientTtlSeconds =
    options.unusedDynamicClientTtlSeconds ?? 24 * 60 * 60;
  if (
    !Number.isSafeInteger(unusedDynamicClientTtlSeconds) ||
    unusedDynamicClientTtlSeconds < 60
  ) {
    throw new TypeError(
      "Identity unusedDynamicClientTtlSeconds must be an integer of at least 60",
    );
  }
  const refreshTokenTtlSeconds =
    options.refreshTokenTtlSeconds ?? 30 * DAY_SECONDS;
  const grantTtlSeconds = options.grantTtlSeconds ?? 365 * DAY_SECONDS;
  if (
    !Number.isSafeInteger(grantTtlSeconds) ||
    grantTtlSeconds < refreshTokenTtlSeconds
  ) {
    throw new TypeError(
      "Identity grantTtlSeconds must be an integer of at least refreshTokenTtlSeconds",
    );
  }
  const loginFailureLimit = options.loginFailureLimit ?? 10;
  if (!Number.isSafeInteger(loginFailureLimit) || loginFailureLimit < 3) {
    throw new TypeError(
      "Identity loginFailureLimit must be an integer of at least 3",
    );
  }
  if (options.requireSecondFactor === true && options.secondFactor === undefined)
    throw new TypeError(
      "Identity requireSecondFactor needs a secondFactor implementation",
    );
  return {
    issuer: issuer.href.replace(/\/$/u, ""),
    issuerPath: issuer.pathname.replace(/\/$/u, ""),
    cookieKeys: [...options.cookieKeys],
    csrfKey: options.interactionCsrfKey,
    resources,
    // Operators configure static clients with the plain secret; the provider
    // only ever sees and compares the storage hash.
    staticClients: (options.staticClients ?? []).map((client) =>
      typeof client.client_secret === "string"
        ? { ...client, client_secret: hashClientSecret(client.client_secret) }
        : client,
    ),
    unusedDynamicClientTtlSeconds,
    allowClientMetadataDocuments: options.allowClientMetadataDocuments ?? true,
    nativeRedirectSchemes: new Set(
      (options.nativeRedirectSchemes ?? DEFAULT_NATIVE_REDIRECT_SCHEMES).map(
        (scheme) => scheme.toLowerCase(),
      ),
    ),
    secondFactor: options.secondFactor,
    requireSecondFactor: options.requireSecondFactor ?? false,
    loginFailureLimit,
    accessTokenTtlSeconds: options.accessTokenTtlSeconds ?? 10 * 60,
    refreshTokenTtlSeconds,
    grantTtlSeconds,
    allowDynamicRegistration: options.allowDynamicRegistration ?? true,
    allowClientMetadataUrl: options.allowClientMetadataUrl ?? (() => true),
    // Client metadata URLs come from untrusted parties: fetch them only
    // from public HTTPS addresses, never following redirects.
    fetch: options.fetch ?? createPublicHttpsFetch(),
    authorizationOptionsFetch:
      options.authorizationOptionsFetch ?? globalThis.fetch,
    secureCookies: options.secureCookies ?? issuer.protocol === "https:",
    audit: options.audit,
  };
};

const emitAudit = (
  audit: ((event: IdentityOidcAuditEvent) => void) | undefined,
  event: IdentityOidcAuditEvent,
): void => {
  try {
    audit?.(event);
  } catch {
    // Audit output must never change authentication behavior.
  }
};

const body = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : {};

const stringField = (value: unknown): string =>
  typeof value === "string" ? value : "";

const safeErrorField = (error: unknown, key: string): string | undefined => {
  if (typeof error !== "object" || error === null) return undefined;
  const value = (error as Readonly<Record<string, unknown>>)[key];
  if (typeof value !== "string" || value.length === 0) return undefined;
  return value.replace(/[\u0000-\u001f\u007f]/gu, " ").slice(0, 500);
};

const METADATA_DOCUMENT_LIMIT_BYTES = 16 * 1_024;
const METADATA_FAILURE_TTL_MS = 60_000;
const METADATA_FAILURE_ENTRIES = 1_000;

/** Reads at most `limit` bytes; undefined means the body was larger. */
const readBounded = async (
  response: Response,
  limit: number,
): Promise<Uint8Array | undefined> => {
  const declared = Number(response.headers.get("content-length") ?? "NaN");
  if (Number.isFinite(declared) && declared > limit) {
    await response.body?.cancel();
    return undefined;
  }
  if (response.body === null) return new Uint8Array();
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > limit) {
      await reader.cancel();
      return undefined;
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks);
};

/**
 * Outbound fetch used by the provider for client metadata documents.
 *
 * - The body is read through a hard byte limit before anything parses it, so
 *   a hostile host cannot make Identity buffer an arbitrarily large (or
 *   highly compressed) document.
 * - Failed URLs are remembered briefly, so repeated authorization requests
 *   for the same broken document do not cause repeated outbound requests.
 * - oidc-provider reads the legacy singular CIMD authentication field, while
 *   ChatGPT also publishes the newer ordered choice list. Nightmoss uses the
 *   proven public-client PKCE exchange when `none` is one of those choices.
 * - One document serves every authorization server, so it may list grant types
 *   Nightmoss does not offer. Those are left out (RFC 7591 section 3.2.1)
 *   instead of refusing the client; it can never use them here.
 */
const createMetadataFetch = (
  fetcher: typeof globalThis.fetch,
  now: () => number = Date.now,
) => {
  const failures = new Map<string, number>();
  const remember = (url: string): void => {
    failures.delete(url);
    failures.set(url, now() + METADATA_FAILURE_TTL_MS);
    while (failures.size > METADATA_FAILURE_ENTRIES) {
      const oldest = failures.keys().next().value;
      if (oldest === undefined) break;
      failures.delete(oldest);
    }
  };
  const recentlyFailed = (url: string): boolean => {
    const until = failures.get(url);
    if (until === undefined) return false;
    if (until > now()) return true;
    failures.delete(url);
    return false;
  };

  const fetch: typeof globalThis.fetch = async (input, init) => {
    const requestUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : input.url;
    let response: Response;
    try {
      response = await fetcher(input, init);
    } catch (error) {
      remember(requestUrl);
      throw error;
    }
    if (!response.ok) {
      remember(requestUrl);
      return response;
    }
    const bytes = await readBounded(response, METADATA_DOCUMENT_LIMIT_BYTES);
    if (bytes === undefined) {
      remember(requestUrl);
      return new Response(null, { status: 413 });
    }
    const headers = new Headers(response.headers);
    headers.delete("content-encoding");
    headers.delete("content-length");
    const text = Buffer.from(bytes).toString("utf8");
    const rebuilt = (payload: string): Response =>
      new Response(payload, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });

    let metadata: Record<string, unknown>;
    try {
      const parsed = JSON.parse(text) as unknown;
      if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed))
        return rebuilt(text);
      metadata = parsed as Record<string, unknown>;
    } catch {
      return rebuilt(text);
    }

    if (
      metadata["client_id"] !== requestUrl ||
      !Array.isArray(metadata["redirect_uris"])
    )
      return rebuilt(text);
    const choices = metadata["token_endpoint_auth_methods_supported"];
    const grantTypes = metadata["grant_types"];
    return rebuilt(
      JSON.stringify({
        ...metadata,
        ...(Array.isArray(choices) && choices.includes("none")
          ? { token_endpoint_auth_method: "none" }
          : {}),
        ...(Array.isArray(grantTypes) && grantTypes.includes("authorization_code")
          ? {
              grant_types: grantTypes.filter(
                (value) =>
                  value === "authorization_code" || value === "refresh_token",
              ),
            }
          : {}),
      }),
    );
  };
  return { fetch, recentlyFailed };
};

const loginKey = (login: string): string =>
  login.normalize("NFKC").trim().toLowerCase().slice(0, 320);

const KNOWN_DEVICE_COOKIE = "nightmoss_known_device";

/** Marks a browser that completed a login for this account before. */
const KNOWN_DEVICE_SECONDS = 30 * 24 * 60 * 60;
const knownDeviceValue = (key: string, login: string, id: string, version: number): string => {
  const expiry = Math.floor(Date.now() / 1000) + KNOWN_DEVICE_SECONDS;
  const body = Buffer.from(JSON.stringify([id, version, expiry])).toString("base64url");
  return body + "." + knownDeviceSignature(key, login, body);
};

const knownDeviceSignature = (key: string, login: string, body: string): string =>
  createHmac("sha256", key).update(JSON.stringify(["known-device", loginKey(login), body])).digest("base64url");

const isKnownDevice = async (accounts: IdentityAccountDirectory, key: string, login: string, value?: string) => {
  if (!value || value.length > 2048) return false;
  const [body, mac, ...rest] = value.split(".");
  if (!body || !mac || rest.length || !sameString(mac, knownDeviceSignature(key, login, body))) return false;
  const [id, version, expiry] = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as [string, number, number];
  if (expiry <= Date.now() / 1000) return false;
  const account = await accounts.findAccountById(id);
  return account?.status === "active" && loginKey(account.login) === loginKey(login) &&
    (account.authenticationVersion ?? 0) === version;
};

const cookieValue = (header: string, name: string): string | undefined => {
  for (const part of header.split(";")) {
    const separator = part.indexOf("=");
    if (separator > 0 && part.slice(0, separator).trim() === name)
      return part.slice(separator + 1).trim();
  }
  return undefined;
};

const sameString = (left: string, right: string): boolean => {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
};

type SecondFactorStage = "password" | "verified";

interface SecondFactorTicket {
  readonly authenticationVersion: number;
  readonly accountId: string;
  readonly login: string;
  /** The second-factor setup shown in this interaction, if one was started. */
  readonly enrollment?: string;
}

const SECOND_FACTOR_TICKET_MS = 5 * 60 * 1_000;

/**
 * Proof, carried in a hidden form field, that this browser passed the
 * password step (or the whole second factor) for one interaction. It is
 * bound to the interaction, the browser's cookies and a short lifetime.
 */
const secondFactorTicket = (
  key: string,
  stage: SecondFactorStage,
  ticket: SecondFactorTicket,
  uid: string,
  cookie: string,
): string => {
  const body = Buffer.from(
    JSON.stringify({
      s: stage,
      a: ticket.accountId,
      v: ticket.authenticationVersion,
      l: ticket.login,
      t: ticket.enrollment,
      u: uid,
      e: Date.now() + SECOND_FACTOR_TICKET_MS,
    }),
    "utf8",
  ).toString("base64url");
  const signature = createHmac("sha256", key)
    .update("second-factor\0")
    .update(body)
    .update("\0")
    .update(cookie)
    .digest("base64url");
  return `${body}.${signature}`;
};

const readSecondFactorTicket = (
  key: string,
  stage: SecondFactorStage,
  candidate: unknown,
  uid: string,
  cookie: string,
): SecondFactorTicket | null => {
  if (typeof candidate !== "string" || candidate.length > 2_048) return null;
  const [body, signature, ...rest] = candidate.split(".");
  if (body === undefined || signature === undefined || rest.length > 0)
    return null;
  const expected = createHmac("sha256", key)
    .update("second-factor\0")
    .update(body)
    .update("\0")
    .update(cookie)
    .digest("base64url");
  if (!sameString(signature, expected)) return null;
  try {
    const value = JSON.parse(
      Buffer.from(body, "base64url").toString("utf8"),
    ) as Record<string, unknown>;
    return value["s"] === stage &&
      value["u"] === uid &&
      typeof value["e"] === "number" &&
      value["e"] > Date.now() &&
      typeof value["a"] === "string" &&
      typeof value["v"] === "number" && Number.isSafeInteger(value["v"]) &&
      typeof value["l"] === "string"
      ? {
          accountId: value["a"],
          login: value["l"],
          authenticationVersion: value["v"],
          ...(typeof value["t"] === "string" ? { enrollment: value["t"] } : {}),
        }
      : null;
  } catch {
    return null;
  }
};

const STALE_FORM = "This page is out of date, for example because another sign-in was started in this browser.";
const UNEXPECTED_STEP = "This step does not belong to the current sign-in.";
const CHANGED_ACCOUNT = "The account changed while you were signing in.";

const csrfToken = (key: string, uid: string, cookie: string): string =>
  createHmac("sha256", key)
    .update(uid)
    .update("\0")
    .update(cookie)
    .digest("base64url");

const validCsrf = (
  key: string,
  uid: string,
  cookie: string,
  candidate: unknown,
): boolean => {
  if (typeof candidate !== "string" || candidate.length > 100) return false;
  const actual = Buffer.from(candidate, "utf8");
  const expected = Buffer.from(csrfToken(key, uid, cookie), "utf8");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
};

const formActionSource = (uri: string): string => {
  const parsed = new URL(uri);
  return parsed.protocol === "http:" || parsed.protocol === "https:"
    ? parsed.origin
    : parsed.protocol;
};

const securityHeaders = (issuer: string, redirectUri?: string, hasLogo = false) => {
  const formActionSources = new Set([formActionSource(issuer)]);
  if (redirectUri !== undefined) {
    formActionSources.add(formActionSource(redirectUri));
  }
  return {
    "cache-control": "no-store",
    "content-security-policy":
      "default-src 'none'; style-src 'unsafe-inline'; " +
      (hasLogo ? "img-src data:; " : "") +
      `form-action ${[...formActionSources].join(" ")}; ` +
      "base-uri 'none'; frame-ancestors 'none'",
    "referrer-policy": "no-referrer",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
  } as const;
};

export const createIdentityOidcRuntime = (
  accounts: IdentityAccountDirectory,
  artifacts: OidcArtifactStore,
  inputOptions: IdentityOidcOptions,
): IdentityOidcRuntime => {
  const options = normalizeOptions(inputOptions);
  const loginBranding = inputOptions.findLoginBranding ?? ((id: string) => inputOptions.loginBranding?.get(id));
  // `email` is available to configured clients only: self-registered clients
  // are limited to the scopes listed further down.
  const scopes = new Set(["openid", "profile", "email", "offline_access"]);
  for (const resource of options.resources.values()) {
    for (const scope of resource.scopes) scopes.add(scope);
  }
  const registrationEndpoint = `${options.issuer}/reg`;
  // Self-registered clients are created by anyone on the internet. They may
  // only ask for the identity scopes and for scopes a resource opted in to.
  const dynamicClientScopes = new Set(["openid", "profile", "offline_access"]);
  for (const resource of options.resources.values()) {
    for (const scope of resource.dynamicClientScopes)
      dynamicClientScopes.add(scope);
  }
  const findResource = async (indicator: string) =>
    options.resources.get(indicator) ?? await inputOptions.findManagedResource?.(indicator);
  const staticClientIds = new Set(
    options.staticClients.map((client) => client.client_id),
  );
  const isSelfRegistered = (client: ClientRecord | undefined): boolean =>
    client === undefined ||
    (!staticClientIds.has(client.clientId) &&
      client["managed_by"] !== MANAGED_APPLICATION &&
      managedServiceAccountId(client) === undefined);
  const metadataFetch = createMetadataFetch(options.fetch);
  /** Asks whether the address behind the current request may cause a fetch. */
  const fetchBudget = new AsyncLocalStorage<() => Promise<boolean>>();
  const hashedArtifacts = withHashedTokenIds(artifacts);
  // Serialize redemption of a single credential within this process. Storage
  // also enforces single use across issuer instances.
  const lockCredential = keyedLock();
  const tokenRequest = new AsyncLocalStorage<Map<string, () => void>>();
  // Sign-in sessions belong to the credentials they were created with. The
  // version is stored next to the session, because deleting its row is not
  // enough: oidc-provider writes a session back at the end of every request,
  // also when the account was recovered while that request was running.
  const loadedSessions = new WeakMap<object, OidcArtifact>();
  const isCurrent = async (accountId: unknown, version: unknown) => {
    if (typeof accountId !== "string" || typeof version !== "number") return false;
    const account = await accounts.findAccountById(accountId);
    return account?.status === "active" && (account.authenticationVersion ?? 0) === version;
  };
  const currentSession = async (found: OidcArtifact | null) =>
    found === null || found.payload.accountId === undefined ||
    await isCurrent(found.payload.accountId, found.payload["authenticationVersion"])
      ? found
      : null;
  const saveSession = async (value: OidcArtifact): Promise<void> => {
    const context = Provider.ctx as (SessionContext & object) | undefined;
    const loaded = context && loadedSessions.get(context);
    const { accountId } = value.payload;
    const login = context?.oidc?.result?.login;
    const authenticationVersion =
      login !== undefined && login.accountId === accountId
        ? login.authenticationVersion
        : loaded?.payload.accountId === accountId
          ? loaded?.payload["authenticationVersion"]
          : undefined;
    // oidc-provider makes every new grant the one of this browser session,
    // which ends the connection that depended on the previous one. Grants with
    // a selection do not depend on the session, so it keeps what it had.
    const authorizations = value.payload["authorizations"] as SessionAuthorizations | undefined;
    const grant = context?.oidc?.entities?.Grant;
    const clientId = grant?.clientId;
    const previous = loaded?.payload.accountId === accountId
      ? (loaded?.payload["authorizations"] as SessionAuthorizations | undefined)
      : undefined;
    const kept =
      authorizations === undefined || clientId === undefined || !hasSelection(grant)
        ? undefined
        : {
            ...authorizations,
            [clientId]: { ...authorizations[clientId], grantId: previous?.[clientId]?.grantId },
          };
    const bound = {
      ...value,
      payload: {
        ...value.payload,
        ...(kept === undefined ? {} : { authorizations: kept }),
        ...(accountId === undefined ? {} : { authenticationVersion }),
      },
    };
    if (loaded?.id === value.id) await hashedArtifacts.update(bound);
    else await hashedArtifacts.upsert(bound);
  };
  const providerArtifacts: OidcArtifactStore = {
    ...hashedArtifacts,
    upsert: (value) =>
      value.model === "Session" ? saveSession(value) : hashedArtifacts.upsert(value),
    async findByUid(model, uid) {
      const found = await hashedArtifacts.findByUid(model, uid);
      return model === "Session" ? currentSession(found) : found;
    },
    async find(model, id) {
      if (model === "Session") {
        const session = await currentSession(await hashedArtifacts.find(model, id));
        if (session !== null && Provider.ctx !== undefined)
          // oidc-provider changes the returned object in place.
          loadedSessions.set(Provider.ctx, structuredClone(session));
        return session;
      }
      if (model === "Interaction") {
        const interaction = await hashedArtifacts.find(model, id);
        const login = (interaction?.payload as SessionContext["oidc"])?.result?.login;
        // A login proven before a credential change cannot be resumed after it.
        return login === undefined || await isCurrent(login.accountId, login.authenticationVersion)
          ? interaction
          : null;
      }
      const held = tokenRequest.getStore();
      const key = model + ":" + id;
      if ((model === "AuthorizationCode" || model === "RefreshToken") && held !== undefined && !held.has(key)) {
        held.set(key, await lockCredential(key));
      }
      if (model === "Client") {
        const metadata = await inputOptions.findManagedClient?.(id);
        if (metadata !== undefined)
          return { model, id, payload: { ...metadata, managed_by: MANAGED_APPLICATION } };
      }
      const found = await hashedArtifacts.find(model, id);
      if (model !== "Client" || found === null) return found;
      const payload = { ...found.payload };
      if (typeof payload.client_secret === "string" && !isHashedClientSecret(payload.client_secret))
        payload.client_secret = hashClientSecret(payload.client_secret);
      if (typeof payload["scope"] === "string") {
        // oidc-provider validates Client scope metadata against the static
        // discovery set. Keep the full persisted binding for live resources.
        payload["registered_scopes"] = payload["scope"];
        const staticScopes = payload["scope"].split(/\s+/u).filter((scope) => scopes.has(scope));
        if (staticScopes.length === 0) delete payload["scope"];
        else payload["scope"] = staticScopes.join(" ");
      }
      return { ...found, payload };
    },
  };

  const permitsResources = async (id: string, indicators: readonly string[]) => {
    if (inputOptions.canAccessResource) {
      for (const indicator of indicators)
        if (!await inputOptions.canAccessResource(id, indicator)) return false;
    }
    return true;
  };
  const policy = interactionPolicy.base();
  policy.get("login")!.checks.add(new interactionPolicy.Check(
    "public_identity_scopes", "Email requires a configured application", ctx => {
      if (ctx.oidc.requestParamScopes.has("email") && isSelfRegistered(ctx.oidc.client as ClientRecord))
        throw new errors.InvalidScope("Email requires a configured application", "email");
      return false;
    },
  ));
  policy.get("consent")!.checks.add(new interactionPolicy.Check(
    "human_resource_access", "Resource access is required", async ctx => {
      const id = ctx.oidc.session?.accountId;
      if (id && !await permitsResources(id, Object.keys(ctx.oidc.resourceServers ?? {})))
        throw new errors.AccessDenied("Account does not have access to the requested resource");
      return false;
    },
  ));
  const hasPublicRedirects = (client: Client): boolean => {
    try {
      // The provider has already applied the rules of the application type.
      publicClientRedirects(
        client.redirectUris ?? [],
        client.postLogoutRedirectUris,
        undefined,
        options.nativeRedirectSchemes,
      );
      return true;
    } catch (error) {
      if (error instanceof DynamicRegistrationError) return false;
      throw error;
    }
  };
  async function consentPermitted(details: InteractionDetails) {
    const indicators = new Set([
      ...[details.params.resource ?? []].flat(),
      ...Object.keys(details.prompt.details.missingResourceScopes ?? {}),
    ]);
    return !!details.session?.accountId && permitsResources(details.session.accountId, [...indicators]);
  }
  async function denyResource(request: FastifyRequest, reply: FastifyReply) {
    reply.hijack();
    await provider.interactionFinished(request.raw, reply.raw, {
      error: "access_denied", error_description: "Account does not have access to the requested resource",
    }, { mergeWithLastSubmission: false });
  }

  /** The requested resources that need a selection, each once. */
  const selectableResources = async (
    indicators: Iterable<string>,
  ): Promise<readonly IdentityResourceServer[]> => {
    const found = new Map<string, IdentityResourceServer>();
    for (const indicator of indicators) {
      const resource = await findResource(indicator);
      if (resource?.authorizationDetails !== undefined)
        found.set(resource.resource, resource);
    }
    return [...found.values()];
  };
  const requestedResources = (ctx: DetailsContext): string[] =>
    Object.keys(ctx.oidc.resourceServers ?? {});

  /**
   * RFC 9396 types by name. Administrators can add them at any time, so this
   * object is brought up to date before the provider reads it.
   */
  const detailTypes: Record<string, { validate: typeof validateRequestedDetail }> = {};
  async function validateRequestedDetail(rawContext: unknown, detail: unknown) {
    const { params } = (rawContext as DetailsContext).oidc;
    const checked = await validateDetail(detail, findResource);
    const indicators = [params.resource ?? []].flat();
    if (indicators.length > 0) {
      const resources = await selectableResources(indicators);
      if (!resources.some(({ resource }) => resource === checked.locations[0]))
        throw invalidDetails(
          "authorization_details name a resource that was not requested",
        );
    }
    refuseDuplicates(parseDetails(params.authorization_details) ?? []);
  }
  const refreshDetailTypes = async (): Promise<void> => {
    const current = new Set<string>();
    for (const resource of [
      ...options.resources.values(),
      ...(await inputOptions.listManagedResources?.() ?? []),
    ])
      if (resource.authorizationDetails !== undefined)
        current.add(resource.authorizationDetails.type);
    for (const type of Object.keys(detailTypes))
      if (!current.has(type)) delete detailTypes[type];
    for (const type of current)
      detailTypes[type] ??= { validate: validateRequestedDetail };
  };

  policy.get("consent")!.checks.add(new interactionPolicy.Check(
    "authorization_details_selection", "Access must be selected for this connection",
    "consent_required", async (rawContext: unknown) => {
      const ctx = rawContext as DetailsContext;
      return ctx.oidc.result?.consent === undefined &&
        (await selectableResources(requestedResources(ctx))).length > 0;
    },
  ));

  /**
   * A limited connection must not become an unlimited one because an
   * administrator turned the selection off for its resource.
   */
  const refuseDroppedSelection = async (
    rar: readonly AuthorizationDetail[] | undefined,
    indicators: readonly string[],
  ): Promise<void> => {
    if (rar === undefined || rar.length === 0) return;
    const open = new Set<string>();
    for (const indicator of indicators) {
      const resource = await findResource(indicator);
      if (resource !== undefined && resource.authorizationDetails === undefined)
        open.add(resource.resource);
    }
    for (const { locations } of rar)
      for (const location of locations)
        // The stored location may be an earlier URL of the resource.
        if (open.has((await findResource(location))?.resource ?? location))
          throw new errors.InvalidGrant(
            "This connection was limited to a selection its resource no longer offers",
          );
  };

  /**
   * Tokens for a resource that needs a selection require one, and a request
   * can only narrow it. Runs before a refresh token is replaced, so a refused
   * request does not use it up; an authorization code is used up by then.
   */
  const checkTokenDetails = async (
    params: { readonly resource?: string | readonly string[]; readonly authorization_details?: string },
    token: { readonly rar?: readonly AuthorizationDetail[] },
    granted: readonly string[],
  ): Promise<void> => {
    const requested = parseDetails(params.authorization_details);
    if (requested !== undefined) {
      for (const detail of requested) await validateDetail(detail, findResource);
      refuseDuplicates(requested);
    }
    const wanted = [params.resource ?? []].flat();
    const indicators = wanted.length > 0 ? wanted : granted;
    await refuseDroppedSelection(token.rar, indicators);
    const resources = await selectableResources(indicators);
    if (requested !== undefined) narrowDetails(token.rar ?? [], requested);
    for (const resource of resources) {
      if (detailsForResource(token.rar, resource).length === 0)
        throw new errors.InvalidGrant("Access to this resource was never selected");
      if (requested !== undefined) refuseEmpty(detailsForResource(requested, resource));
    }
  };
  const detailsForToken = async (
    rawContext: unknown,
    resourceServer: { identifier(): string },
  ): Promise<readonly AuthorizationDetail[] | undefined> => {
    const ctx = rawContext as DetailsContext;
    const resource = await findResource(resourceServer.identifier());
    if (resource?.authorizationDetails === undefined) {
      await refuseDroppedSelection(ctx.oidc.entities.Grant?.rar, [resourceServer.identifier()]);
      return undefined;
    }
    const details = detailsForResource(
      narrowDetails(
        ctx.oidc.entities.Grant?.rar ?? [],
        parseDetails(ctx.oidc.params.authorization_details),
      ),
      resource,
    );
    if (details.length === 0)
      throw new errors.InvalidGrant("Access to this resource was never selected");
    return details;
  };

  const configuration = {
    adapter: createOidcAdapterFactory(providerArtifacts),
    clients: options.staticClients,
    // Applications commonly read name and email from the ID token itself and
    // never call the userinfo endpoint.
    conformIdTokenClaims: false,
    claims: {
      openid: ["sub"],
      profile: ["name", "preferred_username"],
      email: ["email", "email_verified"],
    },
    scopes: [...scopes],
    responseTypes: ["code"],
    clientAuthMethods: ["none", "client_secret_basic"],
    clientDefaults: {
      application_type: "native",
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
    },
    extraClientMetadata: {
      properties: [
        "service_account_id",
        "allowed_resource",
        "managed_by",
        "registered_scopes",
        "software_id",
        "software_version",
      ],
      validator(
        _ctx: unknown,
        key: string,
        value: unknown,
        metadata: Record<string, unknown>,
      ) {
        if (value === undefined) return;
        if (key === "registered_scopes") {
          if (typeof value !== "string") throw new TypeError("Invalid registered client scopes");
        } else if (typeof value !== "string" || value.length < 3 || value.length > 2_048)
          throw new TypeError(`Invalid ${key} client metadata`);
        if (key === "managed_by" && value !== MANAGED_BY_IDENTITY && value !== MANAGED_APPLICATION)
          throw new TypeError("Invalid managed_by client metadata");
        // A metadata document is written by the client itself. It must never
        // be able to claim an administrative binding.
        if (
          RESERVED_CLIENT_METADATA.has(key) &&
          isUrlClientId(metadata["client_id"])
        )
          throw new errors.InvalidClientMetadata(
            `${key} is not permitted for this client`,
          );
        metadata[key] = value;
      },
    },
    cookies: {
      keys: options.cookieKeys,
      long: {
        httpOnly: true,
        sameSite: "lax",
        secure: options.secureCookies,
        signed: true,
      },
      short: {
        httpOnly: true,
        sameSite: "lax",
        secure: options.secureCookies,
        signed: true,
      },
    },
    formats: {
      customizers: {
        jwt(
          rawContext: unknown,
          _token: unknown,
          structured: { payload: Record<string, unknown> },
        ) {
          const serviceAccountId = managedServiceAccountId(
            (rawContext as OidcContext).oidc?.client,
          );
          if (serviceAccountId !== undefined)
            structured.payload.sub = serviceAccountId;
        },
      },
    },
    interactions: {
      policy,
      url: (_ctx: unknown, interaction: { readonly uid: string }) =>
        `${options.issuerPath}/interaction/${encodeURIComponent(interaction.uid)}`,
    },
    // A connection with its own selection gets its own grant. Reusing the
    // grant of this browser would change what an earlier connection may do.
    async loadExistingGrant(rawContext: unknown) {
      const ctx = rawContext as DetailsContext;
      const confirmed = ctx.oidc.result?.consent?.grantId;
      const grantId =
        confirmed ??
        ((await selectableResources(requestedResources(ctx))).length > 0
          ? undefined
          : ctx.oidc.session?.grantIdFor(ctx.oidc.client.clientId));
      if (grantId === undefined) return undefined;
      const grant = await ctx.oidc.provider.Grant.find(grantId);
      // A later sign-in never continues a connection limited to a selection.
      return confirmed === undefined && hasSelection(grant)
        ? undefined
        : grant;
    },
    // By default a refresh token without offline_access ends with the browser
    // session, and when the same application connects again. Connections with
    // a selection are independent of both.
    async expiresWithSession(
      _ctx: unknown,
      code: {
        readonly scopes: ReadonlySet<string>;
        readonly resource?: string | readonly string[];
      },
    ) {
      return !code.scopes.has("offline_access") &&
        (await selectableResources([code.resource ?? []].flat())).length === 0;
    },
    features: {
      // The provider copies plain objects at startup. Without a prototype this
      // one is kept as it is, so `detailTypes` stays current.
      richAuthorizationRequests: Object.assign(
        Object.create(null) as object,
        {
          enabled: true,
          ack: "experimental-01",
          types: detailTypes,
          rarForAuthorizationCode: (ctx: DetailsContext) => ctx.oidc.grant?.rar,
          rarForCodeResponse: detailsForToken,
          rarForRefreshTokenResponse: detailsForToken,
          rarForIntrospectionResponse: () => undefined,
          rarForBackchannelResponse: () => undefined,
        },
      ),
      clientCredentials: { enabled: true },
      devInteractions: { enabled: false },
      registration: { enabled: false },
      rpInitiatedLogout: {
        enabled: true,
        async logoutSource(rawContext: unknown, form: string) {
          const context = rawContext as LogoutContext;
          const hint = context.oidc.entities.IdTokenHint?.payload;
          // The provider has already verified the hint's signature, issuer
          // and audience. Confirm automatically only when it names the
          // account signed in to this browser; anything else needs a click,
          // so a third-party page cannot silently end someone's session.
          const automatic =
            hint !== undefined &&
            typeof hint.sub === "string" &&
            hint.sub === context.oidc.session.accountId;
          const nonce = automatic
            ? randomBytes(18).toString("base64url")
            : undefined;
          const postLogout = context.oidc.params.post_logout_redirect_uri;
          const headers = securityHeaders(
            options.issuer,
            typeof postLogout === "string" ? postLogout : undefined,
          );
          for (const [name, value] of Object.entries(headers))
            context.set(
              name,
              name === "content-security-policy" && nonce !== undefined
                ? `${value}; script-src 'nonce-${nonce}'`
                : value,
            );
          context.type = "html";
          const clientName = context.oidc.client?.clientName;
          context.body = logoutPage({
            form,
            ...(typeof clientName === "string" ? { clientName } : {}),
            ...(nonce === undefined ? {} : { automaticNonce: nonce }),
          });
        },
        async postLogoutSuccessSource(rawContext: unknown) {
          const context = rawContext as LogoutContext;
          for (const [name, value] of Object.entries(
            securityHeaders(options.issuer),
          ))
            context.set(name, value);
          context.type = "html";
          context.body = signedOutPage();
        },
      },
      revocation: { enabled: true },
      clientIdMetadataDocument: {
        enabled: options.allowClientMetadataDocuments,
        ack: "draft-02",
        cacheDuration: { min: 30, max: 86_400 },
        allowFetch: async (_ctx: unknown, clientId: string) => {
          if (metadataFetch.recentlyFailed(clientId)) return false;
          try {
            if (!await options.allowClientMetadataUrl(new URL(clientId))) return false;
            return await fetchBudget.getStore()?.() ?? true;
          } catch {
            return false;
          }
        },
        allowClient: async (_ctx: unknown, client: Client) =>
          [...RESERVED_CLIENT_METADATA].every(
            (key) => (client as ClientRecord)[key] === undefined,
          ) &&
          client.clientAuthMethod === "none" &&
          (client.grantTypes ?? []).every(
            (value) =>
              value === "authorization_code" || value === "refresh_token",
          ) &&
          (client.responseTypes ?? []).every((value) => value === "code") &&
          hasPublicRedirects(client),
      },
      resourceIndicators: {
        enabled: true,
        async getResourceServerInfo(
          rawContext: unknown,
          indicator: string,
          resolvedClient?: Client,
        ) {
          const resource = await findResource(indicator);
          if (resource === undefined) throw new errors.InvalidTarget();
          const client = (resolvedClient ??
            (rawContext as OidcContext).oidc?.client) as
            | ClientRecord
            | undefined;
          if (resource.allowedClientIds && (!client || !resource.allowedClientIds.includes(client.clientId)))
            throw new errors.InvalidTarget("Client is not authorized for this resource");
          const registeredScopes = client?.["registered_scopes"];
          const clientScopes = typeof registeredScopes === "string"
            ? new Set(registeredScopes.split(/\s+/u))
            : undefined;
          let grantable = resource.scopes;
          if ((client?.grantTypes ?? []).includes("client_credentials")) {
            if (resource.authorizationDetails !== undefined)
              throw new errors.InvalidTarget(
                "this resource requires a selection by a person",
              );
            const serviceAccountId = managedServiceAccountId(client);
            // A resource keeps its earlier URLs, so the credential and the
            // request may name the same resource differently.
            const bound = client?.["allowed_resource"];
            if (
              serviceAccountId === undefined ||
              typeof bound !== "string" ||
              (bound !== indicator && (await findResource(bound))?.resource !== resource.resource)
            )
              throw new errors.InvalidTarget();
            grantable = (resource.serviceAccountScopes ?? resource.scopes)
              .filter((scope) => clientScopes?.has(scope) === true);
            const requested = (rawContext as OidcContext).oidc?.params?.scope
              ?.split(/\s+/u).filter(Boolean) ?? [];
            const invalidScope = requested.find((scope) => !grantable.includes(scope));
            if (invalidScope !== undefined)
              throw new errors.InvalidScope("requested scope is not allowed", invalidScope);
            if (grantable.length === 0) throw new errors.InvalidTarget();
            const account = await accounts.findAccountById(serviceAccountId);
            if (account?.status !== "active")
              throw new errors.InvalidGrant(
                "Service account is not active",
              );
          }
          else if (isSelfRegistered(client)) {
            grantable = (resource.dynamicClientScopes ?? [])
              .filter((scope) => clientScopes?.has(scope) ?? true);
            if (grantable.length === 0)
              throw new errors.InvalidTarget(
                "this resource is not available to self-registered clients",
              );
          }
          return {
            scope: grantable.join(" "),
            audience: resource.audience,
            accessTokenTTL: options.accessTokenTtlSeconds,
            accessTokenFormat: "jwt",
            jwt: { sign: { alg: "RS256" } },
          };
        },
      },
    },
    discovery: {
      registration_endpoint: options.allowDynamicRegistration
        ? registrationEndpoint
        : undefined,
    },
    routes: {
      authorization: `${options.issuerPath}/auth`,
      end_session: `${options.issuerPath}/session/end`,
      jwks: `${options.issuerPath}/jwks`,
      pushed_authorization_request: `${options.issuerPath}/request`,
      revocation: `${options.issuerPath}/token/revocation`,
      token: `${options.issuerPath}/token`,
      userinfo: `${options.issuerPath}/me`,
    },
    findAccount: async (ctx: OidcGrantContext, id: string, token?: object) => {
      // The provider supplies the validated authorization code or refresh token here,
      // even when the token request omits its resource parameter.
      if (ctx.oidc?.route === "token" && isSelfRegistered(ctx.oidc.client) &&
          token && "scope" in token && typeof token.scope === "string" &&
          token.scope.split(" ").includes("email"))
        throw new errors.InvalidGrant("Email requires a configured application");
      if (token && "resource" in token) {
        const resource = token.resource;
        const indicators = typeof resource === "string" ? [resource] : Array.isArray(resource) ? resource : [];
        for (const indicator of indicators) {
          const allowed = (await findResource(indicator))?.allowedClientIds;
          if (allowed && (!ctx.oidc?.client || !allowed.includes(ctx.oidc.client.clientId)))
            throw new errors.InvalidGrant("Client access to this resource was removed");
        }
        if (!await permitsResources(id, indicators)) throw new errors.InvalidGrant("Resource access was removed");
        if (ctx.oidc?.route === "token")
          await checkTokenDetails(
            ctx.oidc.params ?? {},
            token as { readonly rar?: readonly AuthorizationDetail[] },
            indicators,
          );
      }
      const account = await accounts.findAccountById(id);
      if (account === null || account.status !== "active") return undefined;
      return {
        accountId: account.id,
        async claims() {
          return {
            sub: account.id,
            name: account.displayName,
            preferred_username: account.login,
            // Logins are administrator-assigned; an address is reported
            // only when the login is one, and never as verified.
            ...(!isSelfRegistered(ctx.oidc?.client) && /^[^\s@]+@[^\s@]+\.[^\s@]+$/u.test(account.login)
              ? { email: account.login, email_verified: false }
              : {}),
          };
        },
      };
    },
    // Some OAuth clients (including current ChatGPT CIMD clients) declare the
    // refresh_token grant without requesting the OIDC-specific offline_access
    // scope. Honor the declared grant instead of making interoperability depend
    // on that optional scope name.
    issueRefreshToken: (_ctx: unknown, client: Client) =>
      client.grantTypeAllowed("refresh_token"),
    rotateRefreshToken: true,
    pkce: {
      required: () => true,
    },
    ttl: {
      AccessToken: options.accessTokenTtlSeconds,
      ClientCredentials: options.accessTokenTtlSeconds,
      AuthorizationCode: 60,
      // Refreshing never extends the grant, so this ends every connection.
      Grant: options.grantTtlSeconds,
      IdToken: options.accessTokenTtlSeconds,
      Interaction: 15 * 60,
      RefreshToken: options.refreshTokenTtlSeconds,
      Session: 8 * 60 * 60,
    },
    extraTokenClaims: async (
      rawContext: unknown,
      token: {
        readonly clientId?: string;
        readonly accountId?: string;
        readonly grantId?: string;
        readonly rar?: readonly AuthorizationDetail[];
      },
    ) => {
      const serviceAccountId = managedServiceAccountId(
        (rawContext as OidcContext).oidc?.client,
      );
      // Lets resource servers reject tokens issued before a credential reset.
      const account = await accounts.findAccountById(
        serviceAccountId ?? token.accountId ?? "",
      );
      // Also covers requests without a resource, which skip the resource check.
      if (serviceAccountId !== undefined && account?.status !== "active")
        throw new errors.InvalidGrant("Service account is not active");
      const authenticationVersion = account?.authenticationVersion;
      return {
        token_use: "access",
        ...(token.clientId === undefined ? {} : { client_id: token.clientId }),
        ...(serviceAccountId === undefined ? {} : { sub: serviceAccountId }),
        ...(authenticationVersion === undefined
          ? {}
          : { auth_ver: authenticationVersion }),
        // Tells connections of the same application and person apart.
        ...(token.rar === undefined || token.grantId === undefined
          ? {}
          : { grant_id: token.grantId }),
      };
    },
    fetch: metadataFetch.fetch,
    async renderError(
      rawContext: unknown,
      out: Readonly<Record<string, unknown>>,
    ) {
      const context = rawContext as {
        type: string;
        body: string;
        set(name: string, value: string): void;
      };
      for (const [name, value] of Object.entries(
        securityHeaders(options.issuer),
      ))
        context.set(name, value);
      context.type = "html";
      context.body = errorPage({
        error: typeof out["error"] === "string" ? out["error"] : "error",
        ...(typeof out["error_description"] === "string"
          ? { description: out["error_description"] }
          : {}),
      });
    },
    jwks: inputOptions.jwks,
  } as unknown as Configuration;

  const provider = new Provider(options.issuer, configuration);
  // Type names come from requests: "constructor" must not find anything.
  // The provider checks for a plain object, so this can only happen here.
  Object.setPrototypeOf(detailTypes, null);
  provider.proxy = true;
  const callback = provider.callback();
  // Self-registered clients expire unless somebody actually uses them. They
  // are renewed at most once a day, so one day more than a refresh token lasts
  // is the minimum; the second day is a margin.
  const usedDynamicClientTtlSeconds = Math.max(
    options.refreshTokenTtlSeconds + 2 * DAY_SECONDS,
    30 * DAY_SECONDS,
  );
  const keepDynamicClient = async (clientId: string): Promise<void> => {
    const stored = await artifacts.find("Client", clientId);
    if (stored === null || stored.expiresAt === undefined) return;
    const wanted = Date.now() + usedDynamicClientTtlSeconds * 1_000;
    // Avoid a write per token request: renew at most once a day.
    if (stored.expiresAt.getTime() > wanted - DAY_SECONDS * 1_000) return;
    await artifacts.upsert({
      model: "Client",
      id: clientId,
      payload: stored.payload,
      expiresAt: new Date(wanted),
    });
  };
  const issuerUrl = new URL(options.issuer);
  const passwordFailures = failureWindow(options.loginFailureLimit);
  // A second factor has only a million values, so it gets a tighter budget
  // and no exemption.
  const secondFactorFailures = failureWindow(5);
  let grantLoggingRegistered = false;
  const interactionRoot = `${options.issuerPath}/interaction`;
  const registrationPath = `${options.issuerPath}/reg`;
  const discoveryAliases = new Map([
    [
      `${options.issuerPath}/.well-known/openid-configuration`,
      "/.well-known/openid-configuration",
    ],
    [
      `/.well-known/openid-configuration${options.issuerPath}`,
      "/.well-known/openid-configuration",
    ],
    [
      `${options.issuerPath}/.well-known/oauth-authorization-server`,
      "/.well-known/oauth-authorization-server",
    ],
    [
      `/.well-known/oauth-authorization-server${options.issuerPath}`,
      "/.well-known/oauth-authorization-server",
    ],
  ]);

  return Object.freeze({
    issuer: options.issuer,
    provider,

    async registerHttp(app: FastifyInstance) {
      if (!grantLoggingRegistered) {
        grantLoggingRegistered = true;
        provider.on(
          "grant.error",
          (rawContext: unknown, error: unknown) => {
            const context = rawContext as OidcGrantContext;
            app.log.warn(
              {
                oauthError: safeErrorField(error, "error"),
                oauthErrorDescription: safeErrorField(
                  error,
                  "error_description",
                ),
                oauthErrorDetail: safeErrorField(error, "error_detail"),
                route: context.oidc?.route,
                method: context.method,
                clientAuthMethod:
                  context.oidc?.client?.clientAuthMethod,
              },
              "OIDC token grant failed",
            );
          },
        );
        provider.on("grant.success", (rawContext: unknown) => {
          const clientId = (rawContext as OidcContext).oidc?.client?.clientId;
          if (clientId === undefined) return;
          keepDynamicClient(clientId).catch((error: unknown) => {
            app.log.warn(errorLogFields(error), "Could not renew OAuth client");
          });
        });
      }
      await app.register(async (scope) => {
        await scope.register(formbody);
        await scope.register(rateLimit, {
          global: false,
          max: 30,
          timeWindow: "1 minute",
        });

        const delegateToProvider = async (
          request: FastifyRequest,
          reply: FastifyReply,
          alias?: string,
        ): Promise<void> => {
          const requestUrl = new URL(
            request.raw.url ?? "/",
            "http://identity.local",
          );
          const originalUrl = request.raw.url;
          const targetPath =
            alias ?? requestUrl.pathname;
          request.raw.url = `${targetPath}${requestUrl.search}`;
          if (/(?:\/auth|\/request|\/token|^\/\.well-known\/.+)$/u.test(targetPath))
            await refreshDetailTypes();
          // The provider trusts forwarding headers. Whatever a client or an
          // intermediate sent, it only ever sees the configured issuer.
          const headers = request.raw.headers;
          headers.host = issuerUrl.host;
          headers["x-forwarded-host"] = issuerUrl.host;
          headers["x-forwarded-proto"] = issuerUrl.protocol.slice(0, -1);
          // Stored client secrets are hashes, so the presented secret is
          // hashed before the provider compares it.
          if (/^basic /iu.test(headers.authorization ?? "")) {
            const hashed = hashBasicAuthorization(headers.authorization ?? "");
            if (hashed === undefined) delete headers.authorization;
            else headers.authorization = hashed;
          }
          reply.hijack();
          try {
            await callback(request.raw, reply.raw);
          } finally {
            request.raw.url = originalUrl;
          }
        };

        /** A per-address budget; answers the request once it is spent. */
        const withinBudget = (max: number) => {
          const limit = scope.createRateLimit({ max, timeWindow: "1 minute" });
          return async (request: FastifyRequest, reply: FastifyReply): Promise<boolean> => {
            const budget = await limit(request);
            if (budget.isAllowed || !budget.isExceeded) return true;
            reply
              .code(429)
              .header("cache-control", "no-store")
              .send({ error: "temporarily_unavailable" });
            return false;
          };
        };

        // Any endpoint that takes a client id can trigger an outbound metadata
        // fetch, so all of them share one budget for documents not yet known.
        const metadataLimit = scope.createRateLimit({
          max: 30,
          timeWindow: "1 minute",
        });
        scope.addHook("onRequest", (request, _reply, done) => {
          fetchBudget.run(async () => {
            const budget = await metadataLimit(request);
            return budget.isAllowed || !budget.isExceeded;
          }, done);
        });

        const tokenBudget = withinBudget(60);
        scope.route({
          method: "POST",
          url: `${options.issuerPath}/token`,
          onRequest: async (request, reply) => {
            if (!await tokenBudget(request, reply)) return reply;
            const held = new Map<string, () => void>();
            try {
              await tokenRequest.run(held, () =>
                delegateToProvider(request, reply),
              );
            } finally {
              for (const release of held.values()) release();
            }
          },
          handler: async () => undefined,
        });

        // The provider's own router also matches other spellings of a path
        // (letter case, trailing slash). Only exact paths are passed on, so no
        // spelling gets around a budget.
        const providerRoutes: readonly {
          readonly method: HTTPMethods[];
          readonly path: string;
          readonly max?: number;
        }[] = [
          { method: ["GET", "POST"], path: "/auth", max: 60 },
          { method: ["GET"], path: "/auth/:uid(^[\\w-]+$)", max: 120 },
          { method: ["POST"], path: "/request", max: 60 },
          { method: ["POST"], path: "/token/revocation", max: 60 },
          { method: ["GET", "POST"], path: "/me" },
          { method: ["GET"], path: "/jwks" },
          { method: ["GET", "POST"], path: "/session/end" },
          { method: ["POST"], path: "/session/end/confirm" },
          { method: ["GET"], path: "/session/end/success" },
          // Preflight requests of browser applications.
          ...["/token", "/token/revocation", "/request", "/me", "/jwks"].map(
            (path) => ({ method: ["OPTIONS" as const], path }),
          ),
        ];
        for (const { method, path, max } of providerRoutes) {
          const budget = max === undefined ? undefined : withinBudget(max);
          scope.route({
            method,
            url: `${options.issuerPath}${path}`,
            onRequest: async (request, reply) => {
              if (budget !== undefined && !await budget(request, reply)) return reply;
              await delegateToProvider(request, reply);
            },
            handler: async () => undefined,
          });
        }
        for (const [path, alias] of discoveryAliases) {
          scope.route({
            method: ["GET", "OPTIONS"],
            url: path,
            onRequest: (request, reply) =>
              delegateToProvider(request, reply, alias),
            handler: async () => undefined,
          });
        }

        /** Ends a sign-in step for a person, who sees the answer in a browser. */
        const stopSignIn = (
          reply: FastifyReply,
          status: number,
          message: string,
          uid?: string,
        ) =>
          reply
            .headers(securityHeaders(options.issuer))
            .type("text/html; charset=utf-8")
            .code(status)
            .send(
              signInStoppedPage({
                message,
                ...(uid === undefined
                  ? {}
                  : { retryUrl: `${interactionRoot}/${encodeURIComponent(uid)}` }),
              }),
            );
        scope.setErrorHandler((error, request, reply) => {
          if (error instanceof errors.SessionNotFound)
            return stopSignIn(reply, error.statusCode, "This sign-in has expired or was already completed.");
          if (
            (error as { readonly statusCode?: number }).statusCode === 429 &&
            request.routeOptions.url?.startsWith(interactionRoot)
          )
            return stopSignIn(reply, 429, "There were too many attempts. Wait a minute before the next one.");
          throw error;
        });

        /**
         * A client with exactly one registered redirect URI may omit the
         * parameter; the person deciding still has to see where they go.
         */
        const redirectTargetOf = (details: InteractionDetails, client: Client) => {
          const registered = client.redirectUris ?? [];
          return details.params.redirect_uri ??
            (registered.length === 1 ? registered[0] : undefined);
        };

        /** What the consent page shows and what a confirmation can grant. */
        const consentContent = async (details: InteractionDetails, client: Client) => {
          const requestedScopes = new Set(
            (details.params.scope ?? "").split(/\s+/u).filter(Boolean),
          );
          const indicators = new Set([details.params.resource ?? []].flat());
          for (const [resource, values] of Object.entries(
            details.prompt.details.missingResourceScopes ?? {},
          )) {
            indicators.add(resource);
            for (const scope of values) requestedScopes.add(scope);
          }
          const selfRegistered = isSelfRegistered(client as ClientRecord);
          const grantableScopes = new Set([
            "openid",
            "profile",
            ...(selfRegistered ? [] : ["email"]),
            "offline_access",
          ]);
          const resources = [];
          const descriptions = new Map<string, string>();
          for (const indicator of indicators) {
            const resource = await findResource(indicator);
            resources.push({ url: indicator, name: resource?.name });
            for (const [scope, description] of Object.entries(resource?.scopeDescriptions ?? {}))
              descriptions.set(scope, description);
            for (const scope of (selfRegistered
              ? resource?.dynamicClientScopes
              : resource?.scopes) ?? [])
              grantableScopes.add(scope);
          }
          return {
            selfRegistered,
            resources,
            descriptions,
            // Show what would be granted, not what was asked for.
            scopes: [...requestedScopes].filter((scope) => grantableScopes.has(scope)),
            selectable: await selectableResources(indicators),
          };
        };

        /** Asks every resource that needs a selection what can be selected. */
        const loadSelections = async (
          request: FastifyRequest,
          details: InteractionDetails,
          selectable: readonly IdentityResourceServer[],
          scopes: readonly string[],
        ): Promise<
          | { readonly selections: readonly ConsentSelection[] }
          | { readonly failed: string; readonly reason: "refused" | "unavailable" | "nothing-offered" }
        > => {
          const account = await accounts.findAccountById(details.session?.accountId ?? "");
          const requested = parseDetails(details.params.authorization_details);
          const selections: ConsentSelection[] = [];
          for (const resource of selectable) {
            const name =
              resource.name?.replace(/[-_]/gu, " ") || new URL(resource.resource).host;
            if (account?.status !== "active" || resource.authorizationDetails === undefined)
              return { failed: name, reason: "refused" };
            const answer = await fetchAuthorizationOptions({
              fetch: options.authorizationOptionsFetch,
              jwks: inputOptions.jwks,
              issuer: options.issuer,
              configuration: resource.authorizationDetails,
              account,
            });
            if (answer.status === "unavailable")
              request.log.warn(
                { resource: resource.resource, reason: answer.reason },
                "Authorization options are unavailable",
              );
            if (answer.status !== "available")
              return { failed: name, reason: answer.status };
            const wanted = requested?.filter(({ locations }) => locations[0] === resource.resource);
            const offered = offeredOptions(
              answer.options,
              resource,
              new Set(scopes),
              wanted?.length === 0 ? undefined : wanted,
            );
            if (offered.length === 0) return { failed: name, reason: "nothing-offered" };
            selections.push({ resource: resource.resource, type: resource.authorizationDetails.type, name, options: offered });
          }
          return { selections };
        };

        const showConsent = async (
          request: FastifyRequest,
          reply: FastifyReply,
          details: InteractionDetails,
          retry?: { readonly error: string; readonly selected: ReadonlyMap<string, string> },
        ) => {
          if (!await consentPermitted(details)) return denyResource(request, reply);
          const branding = await loginBranding(details.params.client_id);
          const client = await provider.Client.find(details.params.client_id);
          if (client === undefined)
            return stopSignIn(reply, 400, "The application is no longer registered.");
          const clientName = client.clientName ?? client.clientId;
          const redirectTarget = redirectTargetOf(details, client);
          const interactionUrl = `${interactionRoot}/${encodeURIComponent(details.uid)}`;
          const { selectable, ...content } = await consentContent(details, client);
          const loaded = await loadSelections(request, details, selectable, content.scopes);
          reply
            .headers(securityHeaders(options.issuer, redirectTarget, !!branding?.logoPng))
            .type("text/html; charset=utf-8");
          if ("failed" in loaded)
            return reply.code(loaded.reason === "unavailable" ? 503 : 403).send(
              selectionUnavailablePage({
                branding,
                clientName,
                resourceName: loaded.failed,
                reason: loaded.reason,
                retryUrl: interactionUrl,
                abortUrl: `${interactionUrl}/abort`,
              }),
            );
          // An application that asked for specific entries sees them
          // preselected; the person can still remove them.
          const preselected = new Map<string, string>();
          const requested = new Set(
            (parseDetails(details.params.authorization_details) ?? []).flatMap(({ locations }) => locations),
          );
          if (requested.size > 0)
            for (const selection of loaded.selections)
              for (const option of selection.options)
                if (requested.has(selection.resource))
                  preselected.set(
                    selectionKey(selection.resource, option.identifier),
                    option.actions.at(-1) ?? "",
                  );
          return reply.code(retry === undefined ? 200 : 400).send(
            consentPage({
              branding,
              action: `${interactionUrl}/confirm`,
              abortUrl: `${interactionUrl}/abort`,
              clientName,
              clientId: client.clientId,
              ...(redirectTarget === undefined ? {} : { redirectUri: redirectTarget }),
              ...content,
              csrf: csrfToken(options.csrfKey, details.uid, request.headers.cookie ?? ""),
              selections: loaded.selections,
              selected: retry?.selected ?? preselected,
              error: retry?.error,
            }),
          );
        };

        /** The submitted selection, checked against what can be selected now. */
        const readSelection = (
          values: Record<string, unknown>,
          selections: readonly ConsentSelection[],
        ):
          | { readonly details: readonly AuthorizationDetail[] }
          | { readonly error: string; readonly selected: ReadonlyMap<string, string> } => {
          const submitted = new Set(
            [values["entry"] ?? []].flat().filter((key) => typeof key === "string"),
          );
          const details: AuthorizationDetail[] = [];
          const selected = new Map<string, string>();
          for (const selection of selections)
            for (const option of selection.options) {
              const key = selectionKey(selection.resource, option.identifier);
              if (!submitted.delete(key)) continue;
              const level = option.actions.indexOf(stringField(values[`level ${key}`]));
              if (level < 0) {
                submitted.add(key);
                continue;
              }
              selected.set(key, option.actions[level] ?? "");
              details.push({
                type: selection.type,
                locations: [selection.resource],
                identifier: option.identifier,
                actions: option.actions.slice(0, level + 1),
              });
            }
          if (submitted.size > 0)
            return {
              error: "What you can select has changed. Check your selection and allow it again.",
              selected,
            };
          const empty = selections.find(
            ({ resource }) => !details.some(({ locations }) => locations[0] === resource),
          );
          return empty === undefined
            ? { details }
            : {
                error: `Select at least one entry${selections.length > 1 ? ` in ${empty.name}` : ""}, or deny the request.`,
                selected,
              };
        };

        scope.get(`${interactionRoot}/:uid`, async (request, reply) => {
          const details = (await provider.interactionDetails(
            request.raw,
            reply.raw,
          )) as unknown as InteractionDetails;
          const branding = await loginBranding(details.params.client_id);
          const client = await provider.Client.find(details.params.client_id);
          if (client === undefined)
            return stopSignIn(reply, 400, "The application is no longer registered.");
          const clientName =
            typeof client.clientName === "string"
              ? client.clientName
              : client.clientId;
          const cookie = request.headers.cookie ?? "";
          const csrf = csrfToken(options.csrfKey, details.uid, cookie);
          const redirectTarget = redirectTargetOf(details, client);
          reply
            .headers(securityHeaders(options.issuer, redirectTarget, !!branding?.logoPng))
            .type("text/html; charset=utf-8");

          if (details.prompt.name === "login") {
            return reply.send(
              loginPage({
                branding,
                action: `${interactionRoot}/${encodeURIComponent(details.uid)}/login`,
                clientName,
                csrf,
              }),
            );
          }
          if (details.prompt.name === "consent")
            return showConsent(request, reply, details);
          return stopSignIn(reply, 400, UNEXPECTED_STEP);
        });

        const auditBase = (request: FastifyRequest, startedAt: bigint) => ({
          event: "auth.login" as const,
          requestId: request.id,
          method: "POST" as const,
          route: `${options.issuerPath}/interaction/:uid/login`,
          ip: request.ip,
          ...(request.headers["user-agent"] === undefined
            ? {}
            : { userAgent: request.headers["user-agent"].slice(0, 1_024) }),
          durationMs: Number(process.hrtime.bigint() - startedAt) / 1_000_000,
        });

        /** Completes the login prompt once every required factor passed. */
        const finishLogin = async (
          request: FastifyRequest,
          reply: FastifyReply,
          accountId: string,
          login: string,
          authenticationVersion: number | undefined,
          amr: string[],
          startedAt: bigint,
        ): Promise<void> => {
          const account = await accounts.findAccountById(accountId);
          if (account?.status !== "active" || (account.authenticationVersion ?? 0) !== (authenticationVersion ?? 0)) {
            await stopSignIn(reply, 400, CHANGED_ACCOUNT);
            return;
          }
          emitAudit(options.audit, {
            ...auditBase(request, startedAt),
            outcome: "success",
            actorId: accountId,
          });
          // Exempts this browser from the per-account failure throttle.
          reply.raw.setHeader(
            "set-cookie",
            `${KNOWN_DEVICE_COOKIE}=${knownDeviceValue(options.csrfKey, login, accountId, authenticationVersion ?? 0)}; ` +
              `Path=${options.issuerPath}; Max-Age=${KNOWN_DEVICE_SECONDS}; HttpOnly; SameSite=Lax` +
              (options.secureCookies ? "; Secure" : ""),
          );
          const result: InteractionResults = {
            login: {
              accountId,
              amr,
              // Binds the session to the credentials that were checked.
              authenticationVersion: authenticationVersion ?? 0,
            },
          };
          reply.hijack();
          await provider.interactionFinished(request.raw, reply.raw, result, {
            mergeWithLastSubmission: false,
          });
        };

        scope.post(
          `${interactionRoot}/:uid/login`,
          {
            config: { rateLimit: { max: 10, timeWindow: "1 minute" } },
          },
          async (request, reply) => {
            const startedAt = process.hrtime.bigint();
            const { uid } = request.params as { uid: string };
            const values = body(request.body);
            if (
              !validCsrf(
                options.csrfKey,
                uid,
                request.headers.cookie ?? "",
                values.csrf,
              )
            ) {
              emitAudit(options.audit, {
                event: "auth.login",
                outcome: "failure",
                reason: "invalid_csrf",
                requestId: request.id,
                method: "POST",
                route: `${options.issuerPath}/interaction/:uid/login`,
                ip: request.ip,
                ...(request.headers["user-agent"] === undefined
                  ? {}
                  : {
                      userAgent: request.headers["user-agent"].slice(0, 1_024),
                    }),
                durationMs:
                  Number(process.hrtime.bigint() - startedAt) / 1_000_000,
              });
              return stopSignIn(reply, 403, STALE_FORM, uid);
            }
            const details = (await provider.interactionDetails(
              request.raw,
              reply.raw,
            )) as unknown as InteractionDetails;
            const branding = await loginBranding(details.params.client_id);
            if (details.prompt.name !== "login")
              return stopSignIn(reply, 400, UNEXPECTED_STEP, uid);
            const login = stringField(values.login);
            const cookie = request.headers.cookie ?? "";
            const attempts = loginKey(login);
            // Too many failures for this account: refuse without looking at
            // the password, unless this browser signed in to it before.
            if (
              passwordFailures.blocked(attempts) &&
              !await isKnownDevice(accounts, options.csrfKey, login, cookieValue(cookie, KNOWN_DEVICE_COOKIE))
            ) {
              emitAudit(options.audit, {
                ...auditBase(request, startedAt),
                outcome: "failure",
                reason: "throttled",
              });
              return reply
                .headers(securityHeaders(options.issuer, undefined, !!branding?.logoPng))
                .type("text/html; charset=utf-8")
                .code(429)
                .send(throttledPage(branding));
            }
            // Counted before the outcome is known and taken back when the
            // check itself fails.
            passwordFailures.fail(attempts);
            let account;
            try {
              account = await accounts.authenticatePassword(
                login,
                stringField(values.password),
              );
            } catch (error) {
              passwordFailures.forgive(attempts);
              throw error;
            }
            if (account === null || account.status !== "active") {
              emitAudit(options.audit, {
                event: "auth.login",
                outcome: "failure",
                reason: "invalid_credentials",
                requestId: request.id,
                method: "POST",
                route: `${options.issuerPath}/interaction/:uid/login`,
                ip: request.ip,
                ...(request.headers["user-agent"] === undefined
                  ? {}
                  : {
                      userAgent: request.headers["user-agent"].slice(0, 1_024),
                    }),
                durationMs:
                  Number(process.hrtime.bigint() - startedAt) / 1_000_000,
              });
              const client = await provider.Client.find(
                details.params.client_id,
              );
              return reply
                .headers(securityHeaders(options.issuer, undefined, !!branding?.logoPng))
                .type("text/html; charset=utf-8")
                .code(401)
                .send(
                  loginPage({
                    branding,
                    action: `${interactionRoot}/${encodeURIComponent(uid)}/login`,
                    clientName:
                      client?.clientName ?? client?.clientId ?? "OAuth client",
                    csrf: csrfToken(
                      options.csrfKey,
                      uid,
                      request.headers.cookie ?? "",
                    ),
                    login,
                    error: "Login or password is incorrect.",
                  }),
                );
            }
            passwordFailures.clear(attempts);
            const secondFactor = options.secondFactor;
            if (secondFactor !== undefined) {
              const proof = { accountId: account.id, login, authenticationVersion: account.authenticationVersion ?? 0 };
              const enrolled = await secondFactor.isEnrolled(account.id);
              const setup = !enrolled && options.requireSecondFactor
                ? await secondFactor.beginEnrollment(account.id, login, account.authenticationVersion)
                : undefined;
              const page = {
                branding,
                csrf: csrfToken(options.csrfKey, uid, cookie),
                ticket: secondFactorTicket(
                  options.csrfKey,
                  "password",
                  setup === undefined ? proof : { ...proof, enrollment: setup.enrollment },
                  uid,
                  cookie,
                ),
              };
              const html = enrolled
                ? secondFactorPage({
                    ...page,
                    action: `${interactionRoot}/${encodeURIComponent(uid)}/second-factor`,
                  })
                : setup !== undefined
                  ? secondFactorEnrollmentPage({
                      ...page,
                      secret: setup.secret,
                      uri: setup.uri,
                      action: `${interactionRoot}/${encodeURIComponent(uid)}/second-factor/enroll`,
                      required: options.requireSecondFactor,
                    })
                  : accountSignInPage({
                      ...page,
                      login: account.login,
                      action: `${interactionRoot}/${encodeURIComponent(uid)}/second-factor/choice`,
                    });
              return reply
                  .headers(
                    securityHeaders(options.issuer, details.params.redirect_uri, !!branding?.logoPng),
                  )
                  .type("text/html; charset=utf-8")
                  .send(html);
            }
            await finishLogin(request, reply, account.id, login, account.authenticationVersion, ["pwd"], startedAt);
          },
        );

        /** Shared entry checks of the second-factor steps. */
        const secondFactorStep = async (
          request: FastifyRequest,
          reply: FastifyReply,
          stage: SecondFactorStage,
        ) => {
          const { uid } = request.params as { uid: string };
          const values = body(request.body);
          const cookie = request.headers.cookie ?? "";
          if (!validCsrf(options.csrfKey, uid, cookie, values.csrf)) {
            await stopSignIn(reply, 403, STALE_FORM, uid);
            return null;
          }
          const details = (await provider.interactionDetails(
            request.raw,
            reply.raw,
          )) as unknown as InteractionDetails;
          const branding = await loginBranding(details.params.client_id);
          const proof = readSecondFactorTicket(
            options.csrfKey,
            stage,
            values.ticket,
            uid,
            cookie,
          );
          const account = proof && await accounts.findAccountById(proof.accountId);
          if (
            details.prompt.name !== "login" ||
            proof === null || account?.status !== "active" ||
            (account.authenticationVersion ?? 0) !== proof.authenticationVersion ||
            options.secondFactor === undefined
          ) {
            await stopSignIn(reply, 400, UNEXPECTED_STEP, uid);
            return null;
          }
          return {
            uid,
            cookie,
            proof,
            code: stringField(values.code).slice(0, 32),
            secondFactor: options.secondFactor,
            page: {
              branding,
              csrf: csrfToken(options.csrfKey, uid, cookie),
              ticket: stringField(values.ticket),
            },
            headers: securityHeaders(
              options.issuer,
              details.params.redirect_uri,
              !!branding?.logoPng,
            ),
          };
        };

        const secondFactorLimit = {
          config: { rateLimit: { max: 10, timeWindow: "1 minute" } },
        };

        scope.post(
          `${interactionRoot}/:uid/second-factor/choice`,
          secondFactorLimit,
          async (request, reply) => {
            const startedAt = process.hrtime.bigint();
            const step = await secondFactorStep(request, reply, "password");
            if (step === null) return reply;
            const { accountId, login } = step.proof;
            const account = await accounts.findAccountById(accountId);
            if (account?.status !== "active" || options.requireSecondFactor || await step.secondFactor.isEnrolled(accountId))
              return stopSignIn(reply, 400, CHANGED_ACCOUNT, step.uid);
            const choice = body(request.body).choice;
            if (choice === "continue") {
              await finishLogin(request, reply, accountId, login, step.proof.authenticationVersion, ["pwd"], startedAt);
              return;
            }
            if (choice !== "enroll") return stopSignIn(reply, 400, UNEXPECTED_STEP, step.uid);
            const setup = await step.secondFactor.beginEnrollment(accountId, login, step.proof.authenticationVersion);
            return reply.headers(step.headers).type("text/html; charset=utf-8").send(
              secondFactorEnrollmentPage({
                ...step.page,
                // The secret travels with this form, so a setup started
                // elsewhere neither learns nor replaces it.
                ticket: secondFactorTicket(
                  options.csrfKey,
                  "password",
                  { ...step.proof, enrollment: setup.enrollment },
                  step.uid,
                  step.cookie,
                ),
                secret: setup.secret,
                uri: setup.uri,
                action: `${interactionRoot}/${encodeURIComponent(step.uid)}/second-factor/enroll`,
                required: false,
              }),
            );
          },
        );

        scope.post(
          `${interactionRoot}/:uid/second-factor`,
          secondFactorLimit,
          async (request, reply) => {
            const startedAt = process.hrtime.bigint();
            const step = await secondFactorStep(request, reply, "password");
            if (step === null) return reply;
            const { accountId, login } = step.proof;
            const blocked = secondFactorFailures.blocked(accountId);
            let verified = false;
            if (!blocked) {
              secondFactorFailures.fail(accountId);
              try {
                verified = await step.secondFactor.verify(accountId, step.code);
              } catch (error) {
                secondFactorFailures.forgive(accountId);
                throw error;
              }
            }
            if (!verified) {
              emitAudit(options.audit, {
                ...auditBase(request, startedAt),
                outcome: "failure",
                reason: blocked ? "throttled" : "invalid_second_factor",
                actorId: accountId,
              });
              return reply
                .headers(step.headers)
                .type("text/html; charset=utf-8")
                .code(blocked ? 429 : 401)
                .send(
                  blocked
                    ? throttledPage(step.page.branding)
                    : secondFactorPage({
                        ...step.page,
                        action: `${interactionRoot}/${encodeURIComponent(step.uid)}/second-factor`,
                        error: "That code is not valid.",
                      }),
                );
            }
            secondFactorFailures.clear(accountId);
            await finishLogin(request, reply, accountId, login, step.proof.authenticationVersion, ["pwd", "otp"], startedAt);
          },
        );

        scope.post(
          `${interactionRoot}/:uid/second-factor/enroll`,
          secondFactorLimit,
          async (request, reply) => {
            const step = await secondFactorStep(request, reply, "password");
            if (step === null) return reply;
            const { enrollment, ...proof } = step.proof;
            const { accountId, login, authenticationVersion } = proof;
            if (enrollment === undefined)
              return stopSignIn(reply, 400, UNEXPECTED_STEP, step.uid);
            if (await step.secondFactor.isEnrolled(accountId))
              return stopSignIn(reply, 400, "Two-step verification is already set up for this account.", step.uid);
            const codes = await step.secondFactor.confirmEnrollment(
              accountId,
              enrollment,
              step.code,
              authenticationVersion,
            );
            reply.headers(step.headers).type("text/html; charset=utf-8");
            if (codes === null) {
              const { secret, uri } = await step.secondFactor.resumeEnrollment(
                accountId,
                login,
                enrollment,
                authenticationVersion,
              );
              return reply.code(401).send(
                secondFactorEnrollmentPage({
                  ...step.page,
                  secret,
                  uri,
                  action: `${interactionRoot}/${encodeURIComponent(step.uid)}/second-factor/enroll`,
                  required: options.requireSecondFactor,
                  error: "That code is not valid.",
                }),
              );
            }
            return reply.send(
              recoveryCodesPage({
                branding: step.page.branding,
                csrf: step.page.csrf,
                ticket: secondFactorTicket(
                  options.csrfKey,
                  "verified",
                  proof,
                  step.uid,
                  step.cookie,
                ),
                action: `${interactionRoot}/${encodeURIComponent(step.uid)}/second-factor/continue`,
                codes,
              }),
            );
          },
        );

        scope.post(
          `${interactionRoot}/:uid/second-factor/continue`,
          secondFactorLimit,
          async (request, reply) => {
            const startedAt = process.hrtime.bigint();
            const step = await secondFactorStep(request, reply, "verified");
            if (step === null) return reply;
            await finishLogin(
              request,
              reply,
              step.proof.accountId,
              step.proof.login,
              step.proof.authenticationVersion,
              ["pwd", "otp"],
              startedAt,
            );
          },
        );

        scope.post(
          `${interactionRoot}/:uid/confirm`,
          async (request, reply) => {
            const { uid } = request.params as { uid: string };
            const values = body(request.body);
            if (
              !validCsrf(
                options.csrfKey,
                uid,
                request.headers.cookie ?? "",
                values.csrf,
              )
            ) {
              return stopSignIn(reply, 403, STALE_FORM, uid);
            }
            const details = (await provider.interactionDetails(
              request.raw,
              reply.raw,
            )) as unknown as InteractionDetails;
            if (
              details.prompt.name !== "consent" ||
              details.session?.accountId === undefined
            ) {
              return stopSignIn(reply, 400, UNEXPECTED_STEP, uid);
            }
            if (!await consentPermitted(details)) return denyResource(request, reply);
            const extended = provider as ProviderWithGrant;
            const client = await provider.Client.find(details.params.client_id);
            if (client === undefined)
              return stopSignIn(reply, 400, "The application is no longer registered.");
            const { selectable, scopes: shownScopes } = await consentContent(details, client);
            let selected: readonly AuthorizationDetail[] = [];
            if (selectable.length > 0) {
              const loaded = await loadSelections(request, details, selectable, shownScopes);
              if ("failed" in loaded) return showConsent(request, reply, details);
              const selection = readSelection(values, loaded.selections);
              if ("error" in selection) return showConsent(request, reply, details, selection);
              selected = selection.details;
            }
            // A selection always starts a connection of its own.
            const grantId = selected.length > 0 ? undefined : details.grantId;
            const grant =
              grantId === undefined
                ? new extended.Grant({
                    accountId: details.session.accountId,
                    clientId: details.params.client_id,
                  })
                : await extended.Grant.find(grantId);
            if (grant === undefined)
              return stopSignIn(reply, 400, "The earlier permission for this application no longer exists.");
            const missing = details.prompt.details;
            if (missing.missingOIDCScope !== undefined) {
              grant.addOIDCScope(missing.missingOIDCScope.join(" "));
            }
            if (missing.missingOIDCClaims !== undefined) {
              grant.addOIDCClaims([...missing.missingOIDCClaims]);
            }
            for (const [resource, resourceScopes] of Object.entries(
              missing.missingResourceScopes ?? {},
            )) {
              grant.addResourceScope(resource, resourceScopes.join(" "));
            }
            for (const detail of selected) (grant as GrantWithDetails).addRar(detail);
            const savedGrantId = await grant.save();
            await keepDynamicClient(details.params.client_id);
            const result: InteractionResults = {
              consent: grantId === undefined ? { grantId: savedGrantId } : {},
            };
            reply.hijack();
            await provider.interactionFinished(request.raw, reply.raw, result, {
              mergeWithLastSubmission: true,
            });
          },
        );

        scope.get(`${interactionRoot}/:uid/abort`, async (request, reply) => {
          // Fails while the reply can still be answered.
          await provider.interactionDetails(request.raw, reply.raw);
          const result: InteractionResults = {
            error: "access_denied",
            error_description: "The resource owner denied the request",
          };
          reply.hijack();
          await provider.interactionFinished(request.raw, reply.raw, result, {
            mergeWithLastSubmission: false,
          });
        });

        if (options.allowDynamicRegistration) {
          scope.post(
            registrationPath,
            {
              config: { rateLimit: { max: 10, timeWindow: "1 minute" } },
              bodyLimit: 16 * 1_024,
            },
            async (request, reply) => {
              try {
                const managedResources = await inputOptions.listManagedResources?.() ?? [];
                const allowedScopes = new Set(dynamicClientScopes);
                for (const resource of managedResources)
                  for (const scope of resource.dynamicClientScopes ?? []) allowedScopes.add(scope);
                const registered = await registerPublicClient(
                  artifacts,
                  request.body,
                  allowedScopes,
                  new Date(
                    Date.now() + options.unusedDynamicClientTtlSeconds * 1_000,
                  ),
                  options.nativeRedirectSchemes,
                );
                emitAudit(options.audit, {
                  event: "oauth.client.registered",
                  outcome: "success",
                  clientId: String(registered["client_id"]),
                  clientName: String(registered["client_name"]),
                  redirectUris: registered["redirect_uris"] as string[],
                  requestId: request.id,
                  method: "POST",
                  route: registrationPath,
                  ip: request.ip,
                  ...(request.headers["user-agent"] === undefined
                    ? {}
                    : {
                        userAgent: request.headers["user-agent"].slice(
                          0,
                          1_024,
                        ),
                      }),
                });
                return reply
                  .headers({
                    "cache-control": "no-store",
                    pragma: "no-cache",
                  })
                  .code(201)
                  .send(registered);
              } catch (error) {
                if (error instanceof DynamicRegistrationError) {
                  return reply.code(400).send({
                    error: error.code,
                    error_description: error.message,
                  });
                }
                throw error;
              }
            },
          );
        }
      });
    },
  });
};
