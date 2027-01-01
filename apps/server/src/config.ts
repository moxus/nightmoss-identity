import { resolve } from "node:path";
import { DEFAULT_NATIVE_REDIRECT_SCHEMES } from "@nightmoss-identity/identity-oidc";

export class ConfigurationError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = "ConfigurationError";
  }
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
  readonly allowDynamicRegistration: boolean;
  readonly allowClientMetadataDocuments: boolean;
  readonly clientMetadataHosts: readonly string[];
  readonly nativeRedirectSchemes: readonly string[];
  readonly requireSecondFactor: boolean;
  readonly accessTokenTtlSeconds: number;
  readonly refreshTokenTtlSeconds: number;
  readonly grantTtlSeconds: number;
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
): IdentityServerConfig => {
  const issuerValue = environment.IDENTITY_ISSUER;
  if (issuerValue === undefined || issuerValue === "")
    throw new ConfigurationError("IDENTITY_ISSUER is required");
  const issuerUrl = absoluteUrl(issuerValue, "IDENTITY_ISSUER");
  if (issuerUrl.search !== "")
    throw new ConfigurationError("IDENTITY_ISSUER must not contain a query");
  const issuer = issuerUrl.href.replace(/\/$/u, "");
  const dataDirectory = resolve(environment.IDENTITY_DATA_DIR ?? ".data");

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
      ? DEFAULT_NATIVE_REDIRECT_SCHEMES
      : list(environment.IDENTITY_NATIVE_REDIRECT_SCHEMES)
  ).map((scheme) => scheme.toLowerCase());
  // Other reserved schemes are refused when a client is registered. Refusing
  // them here as well would keep an installation that lists one from starting.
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

  const refreshTokenTtlSeconds = integer(
    "IDENTITY_REFRESH_TOKEN_TTL_SECONDS",
    environment.IDENTITY_REFRESH_TOKEN_TTL_SECONDS,
    30 * 24 * 60 * 60,
    5 * 60,
    90 * 24 * 60 * 60,
  );
  const grantTtlSeconds = integer(
    "IDENTITY_GRANT_TTL_SECONDS",
    environment.IDENTITY_GRANT_TTL_SECONDS,
    365 * 24 * 60 * 60,
    5 * 60,
    5 * 365 * 24 * 60 * 60,
  );
  // Refresh tokens would promise a lifetime the connection does not have.
  if (grantTtlSeconds < refreshTokenTtlSeconds)
    throw new ConfigurationError(
      `IDENTITY_GRANT_TTL_SECONDS (${grantTtlSeconds}) must not be lower than IDENTITY_REFRESH_TOKEN_TTL_SECONDS (${refreshTokenTtlSeconds})`,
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
    refreshTokenTtlSeconds,
    grantTtlSeconds,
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
