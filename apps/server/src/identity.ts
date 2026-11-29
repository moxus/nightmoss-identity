import type { IdentityDatabaseAdapter } from "@nightmoss-identity/identity-core";
import {
  createIdentityOidcRuntime,
  type IdentityOidcAuditEvent,
  type IdentityOidcRuntime,
} from "@nightmoss-identity/identity-oidc";
import {
  createIdentityService,
  createIdentityUserLifecycleService,
  createServiceAccountService,
  type IdentityService,
  type IdentityUserLifecycleService,
  type ServiceAccountService,
} from "@nightmoss-identity/identity-services";
import { MongoIdentityDatabaseAdapter } from "@nightmoss-identity/identity-storage-mongodb";
import { SqliteIdentityDatabaseAdapter } from "@nightmoss-identity/identity-storage-sqlite";
import { mkdir } from "node:fs/promises";
import { dirname } from "node:path";
import { artifactStore } from "./artifact-store.js";
import {
  ADMIN_CLI_CLIENT_ID,
  ADMIN_WEB_CLIENT_ID,
  adminCallbackUri,
  MANAGEMENT_AUDIENCE,
  MANAGEMENT_SCOPES,
  managementResource,
  type IdentityServerConfig,
} from "./config.js";
import { accountDirectory, secondFactor } from "./directory.js";
import { loadIdentityMaterial } from "./material.js";

const EXPIRED_ARTIFACT_SWEEP_MS = 60 * 60 * 1_000;

export interface IdentityDirectoryServices {
  readonly database: IdentityDatabaseAdapter;
  readonly service: IdentityService;
  readonly lifecycle: IdentityUserLifecycleService;
  /** Absent when the configuration defines no resource for service accounts. */
  readonly serviceAccounts?: ServiceAccountService;
  close(): Promise<void>;
}

export interface Identity extends IdentityDirectoryServices {
  readonly oidc: IdentityOidcRuntime;
  /** Public halves of the signing keys, as served from the JWKS endpoint. */
  readonly verificationKeys: { readonly keys: readonly PublicJwk[] };
}

export interface PublicJwk {
  readonly kty: string;
  readonly kid: string;
  readonly n: string;
  readonly e: string;
  readonly alg: string;
  readonly use: string;
}

const openDatabase = async (
  config: IdentityServerConfig,
): Promise<IdentityDatabaseAdapter> => {
  if (config.storage.adapter === "sqlite") {
    await mkdir(dirname(config.storage.file), { recursive: true, mode: 0o700 });
    return new SqliteIdentityDatabaseAdapter(config.storage.file);
  }
  return new MongoIdentityDatabaseAdapter({
    uri: config.storage.uri,
    databaseName: config.storage.databaseName,
  });
};

/**
 * Opens storage and the account services without the OpenID Provider. This is
 * what the offline administration tool uses.
 */
export const openDirectory = async (
  config: IdentityServerConfig,
): Promise<IdentityDirectoryServices> => {
  const database = await openDatabase(config);
  try {
    await database.initialize();
    const machineResources = config.resources.filter(
      (resource) => resource.serviceAccountScopes.length > 0,
    );
    const serviceAccounts =
      machineResources.length === 0
        ? undefined
        : createServiceAccountService(database, {
            resources: Object.fromEntries(
              machineResources.map((resource) => [
                resource.name,
                {
                  resource: resource.resource,
                  scopes: resource.serviceAccountScopes,
                },
              ]),
            ),
          });
    return {
      database,
      service: createIdentityService(database),
      lifecycle: createIdentityUserLifecycleService(database),
      ...(serviceAccounts === undefined ? {} : { serviceAccounts }),
      close: () => database.close(),
    };
  } catch (error) {
    await database.close().catch(() => undefined);
    throw error;
  }
};

export const initializeIdentity = async (
  config: IdentityServerConfig,
  audit: (event: IdentityOidcAuditEvent) => void = () => undefined,
  warn: (message: string, error: unknown) => void = () => undefined,
): Promise<Identity> => {
  const directory = await openDirectory(config);
  try {
    const material = await loadIdentityMaterial(config);
    await directory.serviceAccounts?.hashStoredClientSecrets();
    const artifacts = artifactStore(directory.database);
    const metadataHosts = new Set(config.clientMetadataHosts);
    const oidc = createIdentityOidcRuntime(
      accountDirectory(directory.service),
      artifacts,
      {
        issuer: config.issuer,
        jwks: material.jwks,
        cookieKeys: material.secrets.cookieKeys,
        interactionCsrfKey: material.secrets.csrfKey,
        staticClients: [
          {
            client_id: ADMIN_CLI_CLIENT_ID,
            client_name: "Nightmoss Identity administration",
            application_type: "native",
            // Native loopback redirects match on any port.
            redirect_uris: ["http://127.0.0.1/callback"],
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
          },
          {
            client_id: ADMIN_WEB_CLIENT_ID,
            client_name: "Nightmoss Identity Console",
            application_type: config.issuer.startsWith("https:") ? "web" : "native",
            redirect_uris: [adminCallbackUri(config.issuer)],
            grant_types: ["authorization_code"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
          },
          ...config.clients.map((client) => ({
            client_id: client.clientId,
            client_name: client.name,
            application_type: client.applicationType,
            redirect_uris: [...client.redirectUris],
            post_logout_redirect_uris: [...client.postLogoutRedirectUris],
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code" as const],
            ...(client.secretHash === undefined
              ? { token_endpoint_auth_method: "none" as const }
              : {
                  token_endpoint_auth_method: "client_secret_basic" as const,
                  client_secret: client.secretHash,
                }),
          })),
        ],
        resources: [
          {
            resource: managementResource(config.issuer),
            audience: MANAGEMENT_AUDIENCE,
            scopes: MANAGEMENT_SCOPES,
          },
          ...config.resources.map((resource) => ({
            resource: resource.resource,
            audience: resource.audience,
            scopes: resource.scopes,
            dynamicClientScopes: resource.dynamicClientScopes,
          })),
        ],
        allowDynamicRegistration: config.allowDynamicRegistration,
        allowClientMetadataDocuments: config.allowClientMetadataDocuments,
        ...(metadataHosts.size === 0
          ? {}
          : {
              allowClientMetadataUrl: (url: URL) =>
                metadataHosts.has(url.hostname.toLowerCase()),
            }),
        nativeRedirectSchemes: config.nativeRedirectSchemes,
        secondFactor: secondFactor(
          directory.database,
          material.secrets.csrfKey,
        ),
        requireSecondFactor: config.requireSecondFactor,
        accessTokenTtlSeconds: config.accessTokenTtlSeconds,
        refreshTokenTtlSeconds: config.refreshTokenTtlSeconds,
        refreshTokenRetryGraceSeconds: config.refreshTokenRetryGraceSeconds,
        audit,
      },
    );
    const sweep = (): void => {
      artifacts.deleteExpired?.(new Date()).catch((error: unknown) => {
        warn("Could not remove expired OAuth artifacts", error);
      });
    };
    sweep();
    const sweepTimer = setInterval(sweep, EXPIRED_ARTIFACT_SWEEP_MS);
    sweepTimer.unref();
    return {
      ...directory,
      oidc,
      verificationKeys: {
        keys: material.jwks.keys.map((key) => {
          const source = key as Record<string, unknown>;
          return {
            kty: String(source.kty),
            kid: String(source.kid),
            n: String(source.n),
            e: String(source.e),
            alg: "RS256",
            use: "sig",
          };
        }),
      },
      async close() {
        clearInterval(sweepTimer);
        await directory.close();
      },
    };
  } catch (error) {
    await directory.close().catch(() => undefined);
    throw error;
  }
};
