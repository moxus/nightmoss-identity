import type { LoginBranding } from "@nightmoss-identity/http-kit/identity-page";
import { readFileSync, statSync } from "node:fs";
import { dirname, resolve } from "node:path";

export class ConfigurationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ConfigurationError";
  }
}

/** A protected API that accepts access tokens from this issuer. */
export interface ResourceConfig {
  /** Short name used when an administrator creates a service-account client. */
  readonly name: string;
  /** Exact RFC 8707 `resource` value clients send. */
  readonly resource: string;
  /** Exact `aud` claim of the issued access tokens. */
  readonly audience: string;
  /** Every scope the resource understands. */
  readonly scopes: readonly string[];
  /** Scopes service accounts (client credentials) may be given. Default: all. */
  readonly serviceAccountScopes: readonly string[];
  /** Scopes self-registered clients (DCR / CIMD) may be given. Default: none. */
  readonly dynamicClientScopes: readonly string[];
}

/** An application configured by the operator (never self-registered). */
export interface ClientConfig {
  readonly clientId: string;
  readonly name: string;
  readonly redirectUris: readonly string[];
  readonly postLogoutRedirectUris: readonly string[];
  /** Present for confidential clients: `sha256:<base64url digest>`. */
  readonly secretHash?: string;
  readonly applicationType: "web" | "native";
}

export interface IdentityServerConfig {
  readonly issuer: string;
  readonly http: {
    readonly host: string;
    readonly port: number;
    readonly trustedProxies: readonly string[];
  };
  readonly storage:
    | { readonly adapter: "sqlite"; readonly file: string }
    | {
        readonly adapter: "mongodb";
        readonly uri: string;
        readonly databaseName: string;
      };
  readonly keysDirectory: string;
  readonly bootstrapTokenHash?: string;
  readonly resources: readonly ResourceConfig[];
  readonly clients: readonly ClientConfig[];
  readonly loginBranding?: ReadonlyMap<string, LoginBranding>;
  readonly allowDynamicRegistration: boolean;
  readonly allowClientMetadataDocuments: boolean;
  readonly clientMetadataHosts: readonly string[];
  readonly nativeRedirectSchemes: readonly string[];
  readonly requireSecondFactor: boolean;
  readonly accessTokenTtlSeconds: number;
  readonly refreshTokenTtlSeconds: number;
  readonly refreshTokenRetryGraceSeconds: number;
  readonly signingKeyStagingSeconds: number;
  readonly signingKeyVerificationSeconds: number;
}

type Environment = Readonly<Record<string, string | undefined>>;

const boolean = (name: string, value: string | undefined, fallback: boolean) => {
  if (value === undefined || value === "") return fallback;
  if (value === "true") return true;
  if (value === "false") return false;
  throw new ConfigurationError(`${name} must be true or false`);
};

const integer = (
  name: string,
  value: string | undefined,
  fallback: number,
  minimum: number,
  maximum: number,
) => {
  if (value === undefined || value === "") return fallback;
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > maximum)
    throw new ConfigurationError(
      `${name} must be an integer between ${minimum} and ${maximum}`,
    );
  return parsed;
};

const list = (value: string | undefined): string[] =>
  (value ?? "")
    .split(",")
    .map((item) => item.trim())
    .filter((item) => item.length > 0);

const SCOPE = /^[\x21\x23-\x5B\x5D-\x7E]{1,128}$/u;
const RESERVED_SCOPES = new Set(["openid", "profile", "email", "offline_access"]);
const NAME = /^[a-z][a-z0-9-]{0,62}$/u;
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{2,99}$/u;
const SECRET_HASH = /^sha256:[A-Za-z0-9_-]{43}$/u;

const object = (value: unknown, where: string): Record<string, unknown> => {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new ConfigurationError(`${where} must be an object`);
  return value as Record<string, unknown>;
};

const string = (value: unknown, where: string): string => {
  if (typeof value !== "string" || value.length === 0)
    throw new ConfigurationError(`${where} must be a non-empty string`);
  return value;
};

const strings = (value: unknown, where: string, fallback?: readonly string[]) => {
  if (value === undefined && fallback !== undefined) return [...fallback];
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string"))
    throw new ConfigurationError(`${where} must be a list of strings`);
  return value as string[];
};

const known = (
  source: Record<string, unknown>,
  allowed: readonly string[],
  where: string,
) => {
  for (const key of Object.keys(source))
    if (!allowed.includes(key))
      throw new ConfigurationError(`${where} has an unknown field "${key}"`);
};

const absoluteUrl = (value: string, where: string): URL => {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ConfigurationError(`${where} must be an absolute URL`);
  }
  if (url.hash !== "" || url.username !== "" || url.password !== "")
    throw new ConfigurationError(
      `${where} must not contain credentials or a fragment`,
    );
  return url;
};

export const parseResources = (value: unknown): ResourceConfig[] => {
  if (value === undefined) return [];
  if (!Array.isArray(value))
    throw new ConfigurationError("resources must be a list");
  const names = new Set<string>();
  const indicators = new Set<string>();
  const audiences = new Set<string>();
  return value.map((raw, index) => {
    const where = `resources[${index}]`;
    const source = object(raw, where);
    known(
      source,
      [
        "name",
        "resource",
        "audience",
        "scopes",
        "serviceAccountScopes",
        "dynamicClientScopes",
      ],
      where,
    );
    const name = string(source.name, `${where}.name`);
    if (!NAME.test(name) || name === "identity-management")
      throw new ConfigurationError(
        `${where}.name must be lower-case letters, digits and dashes and not a built-in name`,
      );
    const resource = string(source.resource, `${where}.resource`);
    absoluteUrl(resource, `${where}.resource`);
    const audience = string(source.audience ?? resource, `${where}.audience`);
    const scopes = strings(source.scopes, `${where}.scopes`);
    if (scopes.length === 0)
      throw new ConfigurationError(`${where}.scopes must not be empty`);
    for (const scope of scopes)
      if (!SCOPE.test(scope) || RESERVED_SCOPES.has(scope))
        throw new ConfigurationError(
          `${where}.scopes contains the invalid or reserved scope "${scope}"`,
        );
    const subset = (field: string, fallback: readonly string[]) => {
      const selected = strings(source[field], `${where}.${field}`, fallback);
      for (const scope of selected)
        if (!scopes.includes(scope))
          throw new ConfigurationError(
            `${where}.${field} contains "${scope}", which is not one of the resource's scopes`,
          );
      return selected;
    };
    if (names.has(name) || indicators.has(resource) || audiences.has(audience))
      throw new ConfigurationError(`${where} repeats a name, resource, or audience`);
    names.add(name);
    indicators.add(resource);
    audiences.add(audience);
    return {
      name,
      resource,
      audience,
      scopes,
      serviceAccountScopes: subset("serviceAccountScopes", scopes),
      dynamicClientScopes: subset("dynamicClientScopes", []),
    };
  });
};

export const parseClients = (value: unknown): ClientConfig[] => {
  if (value === undefined) return [];
  if (!Array.isArray(value)) throw new ConfigurationError("clients must be a list");
  const ids = new Set<string>();
  return value.map((raw, index) => {
    const where = `clients[${index}]`;
    const source = object(raw, where);
    known(
      source,
      [
        "clientId",
        "name",
        "redirectUris",
        "postLogoutRedirectUris",
        "secretHash",
        "applicationType",
      ],
      where,
    );
    const clientId = string(source.clientId, `${where}.clientId`);
    if (
      !CLIENT_ID.test(clientId) ||
      clientId === ADMIN_WEB_CLIENT_ID ||
      clientId.startsWith("svc_") ||
      ids.has(clientId)
    )
      throw new ConfigurationError(
        `${where}.clientId must be unique, 3-100 characters of letters, digits, ".", "_" or "-", and must not use a reserved client ID or start with "svc_"`,
      );
    ids.add(clientId);
    const redirectUris = strings(source.redirectUris, `${where}.redirectUris`);
    if (redirectUris.length === 0)
      throw new ConfigurationError(`${where}.redirectUris must not be empty`);
    for (const uri of redirectUris) absoluteUrl(uri, `${where}.redirectUris`);
    const postLogoutRedirectUris = strings(
      source.postLogoutRedirectUris,
      `${where}.postLogoutRedirectUris`,
      [],
    );
    for (const uri of postLogoutRedirectUris)
      absoluteUrl(uri, `${where}.postLogoutRedirectUris`);
    if (
      source.secretHash !== undefined &&
      (typeof source.secretHash !== "string" ||
        !SECRET_HASH.test(source.secretHash))
    )
      throw new ConfigurationError(
        `${where}.secretHash must be "sha256:" followed by the base64url SHA-256 digest of the secret (see "idctl hash-secret")`,
      );
    const applicationType =
      source.applicationType ??
      (redirectUris.every((uri) => new URL(uri).protocol === "https:")
        ? "web"
        : "native");
    if (applicationType !== "web" && applicationType !== "native")
      throw new ConfigurationError(
        `${where}.applicationType must be "web" or "native"`,
      );
    return {
      clientId,
      name: string(source.name ?? clientId, `${where}.name`),
      redirectUris,
      postLogoutRedirectUris,
      ...(typeof source.secretHash === "string"
        ? { secretHash: source.secretHash }
        : {}),
      applicationType,
    };
  });
};

function loadBranding(value: unknown, directory: string): Map<string, LoginBranding> {
  const result = new Map<string, LoginBranding>();
  for (const [clientId, raw] of Object.entries(object(value, "loginBranding"))) {
    const where = `loginBranding[${JSON.stringify(clientId)}]`;
    const entry = object(raw, where);
    known(entry, ["accentColor", "logoAsset"], where);
    const { accentColor, logoAsset } = entry;
    if (accentColor !== undefined && (typeof accentColor !== "string" || !/^#[0-9a-f]{6}$/iu.test(accentColor)))
      throw new ConfigurationError(`${where}.accentColor must be a six-digit hex color`);
    let logoPng: Buffer | undefined;
    if (logoAsset !== undefined) {
      if (typeof logoAsset !== "string" || !/^[a-z0-9][a-z0-9._-]*\.png$/iu.test(logoAsset))
        throw new ConfigurationError(`${where}.logoAsset must be a PNG filename beside the configuration file`);
      const path = resolve(directory, logoAsset);
      const info = statSync(path, { throwIfNoEntry: false });
      if (!info?.isFile() || info.size > 64 * 1024)
        throw new ConfigurationError(`${where}.logoAsset must be an existing PNG file of at most 64 KiB`);
      logoPng = readFileSync(path);
      if (!logoPng.subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex")))
        throw new ConfigurationError(`${where}.logoAsset lacks a PNG signature`);
    }
    result.set(clientId, {
      ...(accentColor === undefined ? {} : { accentColor }),
      ...(logoPng === undefined ? {} : { logoPng }),
    });
  }
  return result;
}

/** Path of the Identity Management API below the issuer. */
export const managementResource = (issuer: string): string => `${issuer}/v1`;
export const MANAGEMENT_AUDIENCE = "identity-management";
export const MANAGEMENT_SCOPES = [
  "identity:users:read",
  "identity:users:write",
] as const;
/** Built-in public client for administrators (loopback redirect, any port). */
export const ADMIN_CLI_CLIENT_ID = "nightmoss-identity-cli";
export const ADMIN_WEB_CLIENT_ID = "nightmoss-identity-console";
export const MANAGEMENT_CLIENT_IDS = [ADMIN_WEB_CLIENT_ID, ADMIN_CLI_CLIENT_ID] as const;
export const adminCallbackUri = (issuer: string): string =>
  `${issuer}/admin/callback`;

export const loadConfig = (
  environment: Environment = process.env,
  readFile: (path: string) => string = (path) => readFileSync(path, "utf8"),
): IdentityServerConfig => {
  const issuerValue = environment.IDENTITY_ISSUER;
  if (issuerValue === undefined || issuerValue === "")
    throw new ConfigurationError("IDENTITY_ISSUER is required");
  const issuerUrl = absoluteUrl(issuerValue, "IDENTITY_ISSUER");
  if (issuerUrl.search !== "")
    throw new ConfigurationError("IDENTITY_ISSUER must not contain a query");
  const issuer = issuerUrl.href.replace(/\/$/u, "");
  const dataDirectory = resolve(environment.IDENTITY_DATA_DIR ?? ".data");

  let file: Record<string, unknown> = {};
  let loginBranding: Map<string, LoginBranding> | undefined;
  const configFile = environment.IDENTITY_CONFIG_FILE;
  if (configFile !== undefined && configFile !== "") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(readFile(configFile));
    } catch (error) {
      throw new ConfigurationError(
        `IDENTITY_CONFIG_FILE could not be read as JSON: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    file = object(parsed, "IDENTITY_CONFIG_FILE");
    known(file, ["resources", "clients", "loginBranding"], "IDENTITY_CONFIG_FILE");
    if (file.loginBranding !== undefined) loginBranding = loadBranding(file.loginBranding, dirname(configFile));
  }

  const adapter = environment.IDENTITY_STORAGE ?? "sqlite";
  if (adapter !== "sqlite" && adapter !== "mongodb")
    throw new ConfigurationError("IDENTITY_STORAGE must be sqlite or mongodb");
  const mongodbUri = environment.IDENTITY_MONGODB_URI;
  if (adapter === "mongodb" && (mongodbUri === undefined || mongodbUri === ""))
    throw new ConfigurationError(
      "IDENTITY_MONGODB_URI is required with IDENTITY_STORAGE=mongodb",
    );

  const bootstrapTokenHash = environment.IDENTITY_BOOTSTRAP_TOKEN_SHA256;
  if (
    bootstrapTokenHash !== undefined &&
    bootstrapTokenHash !== "" &&
    !/^[A-Za-z0-9_-]{43}$/u.test(bootstrapTokenHash)
  )
    throw new ConfigurationError(
      "IDENTITY_BOOTSTRAP_TOKEN_SHA256 must be a base64url SHA-256 digest",
    );

  const hosts = list(environment.IDENTITY_CLIENT_METADATA_HOSTS).map((host) =>
    host.toLowerCase(),
  );
  if (hosts.some((host) => !/^[a-z0-9.-]{1,253}$/u.test(host)))
    throw new ConfigurationError(
      "IDENTITY_CLIENT_METADATA_HOSTS must be a comma-separated list of host names",
    );
  const schemes = (
    environment.IDENTITY_NATIVE_REDIRECT_SCHEMES === undefined
      ? ["cursor", "vscode"]
      : list(environment.IDENTITY_NATIVE_REDIRECT_SCHEMES)
  ).map((scheme) => scheme.toLowerCase());
  if (
    schemes.some(
      (scheme) =>
        !/^[a-z][a-z0-9+.-]{0,63}$/u.test(scheme) ||
        ["http", "https", "javascript", "data", "file"].includes(scheme),
    )
  )
    throw new ConfigurationError(
      "IDENTITY_NATIVE_REDIRECT_SCHEMES must be a comma-separated list of app URI schemes",
    );

  return {
    issuer,
    http: {
      host: environment.IDENTITY_HTTP_HOST ?? "127.0.0.1",
      port: integer("IDENTITY_HTTP_PORT", environment.IDENTITY_HTTP_PORT, 8080, 0, 65_535),
      trustedProxies: list(environment.IDENTITY_TRUSTED_PROXIES),
    },
    storage:
      adapter === "sqlite"
        ? { adapter, file: resolve(dataDirectory, "identity.sqlite") }
        : {
            adapter,
            uri: mongodbUri as string,
            databaseName: environment.IDENTITY_MONGODB_DATABASE ?? "identity",
          },
    keysDirectory: resolve(dataDirectory, "keys"),
    ...(bootstrapTokenHash === undefined || bootstrapTokenHash === ""
      ? {}
      : { bootstrapTokenHash }),
    resources: parseResources(file.resources),
    clients: parseClients(file.clients),
    ...(loginBranding === undefined ? {} : { loginBranding }),
    // Off by default: a general-purpose provider should not accept clients
    // from the internet unless the operator needs it (for example for MCP).
    allowDynamicRegistration: boolean(
      "IDENTITY_ALLOW_DYNAMIC_REGISTRATION",
      environment.IDENTITY_ALLOW_DYNAMIC_REGISTRATION,
      false,
    ),
    allowClientMetadataDocuments: boolean(
      "IDENTITY_ALLOW_CLIENT_METADATA_DOCUMENTS",
      environment.IDENTITY_ALLOW_CLIENT_METADATA_DOCUMENTS,
      false,
    ),
    clientMetadataHosts: hosts,
    nativeRedirectSchemes: schemes,
    requireSecondFactor: boolean(
      "IDENTITY_REQUIRE_SECOND_FACTOR",
      environment.IDENTITY_REQUIRE_SECOND_FACTOR,
      false,
    ),
    accessTokenTtlSeconds: integer(
      "IDENTITY_ACCESS_TOKEN_TTL_SECONDS",
      environment.IDENTITY_ACCESS_TOKEN_TTL_SECONDS,
      10 * 60,
      60,
      24 * 60 * 60,
    ),
    refreshTokenTtlSeconds: integer(
      "IDENTITY_REFRESH_TOKEN_TTL_SECONDS",
      environment.IDENTITY_REFRESH_TOKEN_TTL_SECONDS,
      14 * 24 * 60 * 60,
      5 * 60,
      90 * 24 * 60 * 60,
    ),
    refreshTokenRetryGraceSeconds: integer(
      "IDENTITY_REFRESH_TOKEN_RETRY_GRACE_SECONDS",
      environment.IDENTITY_REFRESH_TOKEN_RETRY_GRACE_SECONDS,
      0,
      0,
      300,
    ),
    signingKeyStagingSeconds: integer(
      "IDENTITY_SIGNING_KEY_STAGING_SECONDS",
      environment.IDENTITY_SIGNING_KEY_STAGING_SECONDS,
      5 * 60,
      0,
      24 * 60 * 60,
    ),
    signingKeyVerificationSeconds: integer(
      "IDENTITY_SIGNING_KEY_VERIFICATION_SECONDS",
      environment.IDENTITY_SIGNING_KEY_VERIFICATION_SECONDS,
      15 * 60,
      60,
      7 * 24 * 60 * 60,
    ),
  };
};
