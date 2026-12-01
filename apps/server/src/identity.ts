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
  ADMIN_WEB_CLIENT_ID,
  adminCallbackUri,
  type ClientConfig,
  MANAGEMENT_AUDIENCE,
  MANAGEMENT_SCOPES,
  MANAGEMENT_CLIENT_IDS,
  managementResource,
  type IdentityServerConfig,
} from "./config.js";
import { accountDirectory, secondFactor } from "./directory.js";
import { loadIdentityMaterial } from "./material.js";
import { adminCli, IdentityRegistry, issuerClientMetadata } from "./registry.js";

const EXPIRED_ARTIFACT_SWEEP_MS = 60 * 60 * 1_000;

const adminWebClient = (issuer: string): ClientConfig => ({
  clientId: ADMIN_WEB_CLIENT_ID,
  name: "Nightmoss Identity Console",
  applicationType: issuer.startsWith("https:") ? "web" : "native",
  redirectUris: [adminCallbackUri(issuer)],
  postLogoutRedirectUris: [],
});

export interface IdentityDirectoryServices {
  readonly database: IdentityDatabaseAdapter;
  readonly registry: IdentityRegistry;
  readonly service: IdentityService;
  readonly lifecycle: IdentityUserLifecycleService;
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
    const registry = new IdentityRegistry(database, config, adminWebClient(config.issuer));
    await registry.validateConfiguration();
    const serviceAccounts = createServiceAccountService(database, {
      resources: {},
      async findResource(name, repositories) {
        const resource = await registry.resourceByName(name, repositories);
        if (resource === undefined || resource.serviceAccountScopes.length === 0) return undefined;
        return { resource: resource.resource, scopes: resource.serviceAccountScopes };
      },
    });
    return {
      database,
      registry,
      service: createIdentityService(database),
      lifecycle: createIdentityUserLifecycleService(database),
      serviceAccounts,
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
        findLoginBranding: async (id) => {
          const { accentColor, logoPngBase64 } = await directory.registry.applicationBranding(id);
          return {
            ...(accentColor === undefined ? {} : { accentColor }),
            ...(logoPngBase64 === undefined ? {} : { logoPng: Buffer.from(logoPngBase64, "base64") }),
          };
        },
        staticClients: [
          { ...issuerClientMetadata(adminWebClient(config.issuer)), grant_types: ["authorization_code"] },
          ...[adminCli, ...config.clients].map(issuerClientMetadata),
        ],
        async findManagedClient(id) {
          const client = await directory.registry.applicationById(id);
          return client === undefined ? undefined : issuerClientMetadata(client);
        },
        canAccessResource: (id, indicator) => directory.registry.canAccessResource(id, indicator),
        findManagedResource: (indicator) => directory.registry.resourceByIndicator(indicator),
        async listManagedResources() {
          return (await directory.registry.listResources()).items.filter((item) => item.source === "managed");
        },
        resources: [
          {
            name: "Nightmoss Identity",
            scopeDescriptions: {
              "identity:users:read": "View user accounts, applications, protected resources, service accounts and the audit log",
              "identity:users:write": "Manage users and account recovery, change application and resource settings, and issue or revoke credentials",
            },
            resource: managementResource(config.issuer),
            audience: MANAGEMENT_AUDIENCE,
            scopes: MANAGEMENT_SCOPES,
            allowedClientIds: MANAGEMENT_CLIENT_IDS,
          },
          ...config.resources.map((resource) => ({
            name: resource.name,
            resource: resource.resource,
            audience: resource.audience,
            scopes: resource.scopes,
            dynamicClientScopes: resource.dynamicClientScopes,
            serviceAccountScopes: resource.serviceAccountScopes,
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
          material.totpEncryptionKey,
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
