import { createHash, randomBytes, randomUUID } from "node:crypto";
import {
  identityId,
  isActiveIdentityAdministratorAssignment,
  type IdentityAuditEvent,
  type IdentityDatabaseAdapter,
  type IdentityRepositories,
  type IdentityUser,
  type JsonObject,
  type OAuthArtifact,
  type Page,
  type PageRequest,
  type UserId,
} from "@nightmoss-identity/identity-core";

import { IdentityServiceError } from "./errors.js";
import type { IdentityUserView } from "./user-lifecycle-service.js";

export interface ServiceAccountResource {
  readonly resource: string;
  readonly scopes: readonly string[];
}

export interface IssuedConfidentialClient {
  readonly clientId: string;
  /** Returned exactly once. The raw secret is never written to audit data. */
  readonly clientSecret: string;
  readonly serviceAccountId: UserId;
  readonly resource: string;
  readonly scopes: readonly string[];
}

export interface ManagedConfidentialClient {
  readonly clientId: string;
  readonly clientName: string;
  readonly serviceAccountId: UserId;
  readonly resource: string;
  readonly scopes: readonly string[];
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly version: number;
}

export interface ServiceAccountServiceOptions {
  readonly resources: Readonly<Record<string, ServiceAccountResource>>;
  readonly findResource?: (name: string, repositories: IdentityRepositories) => Promise<ServiceAccountResource | undefined>;
  readonly now?: () => Date;
  readonly randomId?: () => string;
  readonly randomBytes?: (size: number) => Buffer;
}

const REVOKED_CONFIDENTIAL_CLIENT_MODEL = "RevokedManagedClient";

const CLIENT_SECRET_HASH_PREFIX = "sha256:";

/**
 * Storage form of a client secret. Only this digest is persisted; the secret
 * itself is returned to the administrator once. Secrets are 48 random bytes,
 * so a single SHA-256 pass is sufficient. `@nightmoss-identity/identity-oidc` hashes the
 * presented secret the same way before comparing and must stay in agreement.
 */
export const storedClientSecret = (secret: string): string =>
  `${CLIENT_SECRET_HASH_PREFIX}${createHash("sha256").update(secret).digest("base64url")}`;

export class ServiceAccountService {
  readonly #database: IdentityDatabaseAdapter;
  readonly #resources: ReadonlyMap<string, ServiceAccountResource>;
  readonly #findResource: ServiceAccountServiceOptions["findResource"];
  readonly #now: () => Date;
  readonly #id: () => string;
  readonly #random: (size: number) => Buffer;

  public constructor(
    database: IdentityDatabaseAdapter,
    options: ServiceAccountServiceOptions,
  ) {
    this.#database = database;
    this.#resources = new Map(Object.entries(options.resources));
    this.#findResource = options.findResource;
    if (this.#resources.size === 0 && this.#findResource === undefined)
      throw new TypeError("At least one service-account resource is required");
    this.#now = options.now ?? (() => new Date());
    this.#id = options.randomId ?? randomUUID;
    this.#random = options.randomBytes ?? randomBytes;
  }

  public async createServiceAccount(input: {
    readonly actorId: UserId;
    readonly displayName: string;
  }): Promise<IdentityUserView> {
    const now = this.#instant();
    const id = identityId<"user">(`svc_${this.#id().replaceAll("-", "_")}`);
    const user: IdentityUser = {
      id,
      normalizedLogin: id,
      displayName: normalizeDisplayName(input.displayName),
      status: "active",
      kind: "service",
      authenticationVersion: 1,
      createdAt: now,
      updatedAt: now,
      version: 0,
    };
    await this.#database.transaction(async (repositories) => {
      await requireHumanAdministrator(repositories, input.actorId);
      await repositories.users.insert(user);
      await repositories.audit.append(
        audit(
          "identity.service-account.created",
          user.id,
          input.actorId,
          now,
          {},
          this.#id,
        ),
      );
    });
    return view(user);
  }

  public async createClient(input: {
    readonly actorId: UserId;
    readonly serviceAccountId: UserId;
    readonly clientName: string;
    readonly resource: string;
    readonly scopes: readonly string[];
  }): Promise<IssuedConfidentialClient> {
    const clientName = normalizeClientName(input.clientName);
    const clientId = `svc_client_${this.#id().replaceAll("-", "_")}`;
    const clientSecret = this.#secret();
    const now = this.#instant();
    const resource = await this.#database.transaction(async (repositories) => {
      await requireHumanAdministrator(repositories, input.actorId);
      await requireActiveServiceAccount(repositories, input.serviceAccountId);
      const resource = await this.#resource(input.resource, input.scopes, repositories);
      await repositories.oauthArtifacts.upsert(
        clientArtifact({
          clientId,
          clientSecret,
          clientName,
          serviceAccountId: input.serviceAccountId,
          resource: resource.resource,
          scopes: input.scopes,
          now,
        }),
      );
      await repositories.audit.append(
        audit(
          "identity.confidential-client.created",
          clientId,
          input.actorId,
          now,
          {
            serviceAccountId: input.serviceAccountId,
            resource: resource.resource,
            scopes: [...input.scopes],
          },
          this.#id,
        ),
      );
      return resource;
    });
    return {
      clientId,
      clientSecret,
      serviceAccountId: input.serviceAccountId,
      resource: resource.resource,
      scopes: [...input.scopes],
    };
  }

  public async listClients(input: {
    readonly actorId: UserId;
    readonly serviceAccountId: UserId;
    readonly page: PageRequest;
  }): Promise<Page<ManagedConfidentialClient>> {
    return this.#database.transaction(async (repositories) => {
      await requireHumanAdministrator(repositories, input.actorId);
      await requireServiceAccount(repositories, input.serviceAccountId);
      const page = await repositories.oauthArtifacts.listByAccount(
        input.serviceAccountId,
        "Client",
        input.page,
      );
      return {
        items: page.items
          .filter(
            (artifact) =>
              artifact.payload.managed_by === "identity-management",
          )
          .map(managedClient),
        ...(page.nextCursor === undefined
          ? {}
          : { nextCursor: page.nextCursor }),
      };
    });
  }

  /**
   * Replaces client secrets that an earlier version stored in the clear by
   * their digest. Safe to run on every start; returns how many were changed.
   */
  public async hashStoredClientSecrets(): Promise<number> {
    const now = this.#instant();
    let changed = 0;
    let after: string | undefined;
    do {
      const users = await this.#database.reads.users.list({
        limit: 100,
        ...(after === undefined ? {} : { after }),
      });
      for (const user of users.items) {
        if (user.kind !== "service") continue;
        changed += await this.#database.transaction(async (repositories) => {
          let count = 0;
          let cursor: string | undefined;
          do {
            const clients = await repositories.oauthArtifacts.listByAccount(
              user.id,
              "Client",
              { limit: 100, ...(cursor === undefined ? {} : { after: cursor }) },
            );
            for (const client of clients.items) {
              const secret = client.payload.client_secret;
              if (
                typeof secret !== "string" ||
                secret.startsWith(CLIENT_SECRET_HASH_PREFIX)
              )
                continue;
              await repositories.oauthArtifacts.upsert({
                ...client,
                payload: {
                  ...client.payload,
                  client_secret: storedClientSecret(secret),
                },
                updatedAt: now,
              });
              count += 1;
            }
            cursor = clients.nextCursor;
          } while (cursor !== undefined);
          return count;
        });
      }
      after = users.nextCursor;
    } while (after !== undefined);
    return changed;
  }

  public async rotateClientSecret(input: {
    readonly actorId: UserId;
    readonly clientId: string;
  }): Promise<IssuedConfidentialClient> {
    const now = this.#instant();
    const clientSecret = this.#secret();
    return this.#database.transaction(async (repositories) => {
      await requireHumanAdministrator(repositories, input.actorId);
      const current = await requireManagedClient(repositories, input.clientId);
      await requireActiveServiceAccount(repositories, current.accountId!);
      const payload = current.payload as Record<string, unknown>;
      const scopes = stringField(payload.scope).split(/\s+/u).filter(Boolean);
      const resource = stringField(payload.allowed_resource);
      await repositories.oauthArtifacts.upsert({
        ...current,
        payload: {
          ...current.payload,
          client_secret: storedClientSecret(clientSecret),
        },
        updatedAt: now,
      });
      await repositories.audit.append(
        audit(
          "identity.confidential-client.secret-rotated",
          input.clientId,
          input.actorId,
          now,
          { serviceAccountId: current.accountId!, resource },
          this.#id,
        ),
      );
      return {
        clientId: input.clientId,
        clientSecret,
        serviceAccountId: current.accountId!,
        resource,
        scopes,
      };
    });
  }

  public async revokeClient(input: {
    readonly actorId: UserId;
    readonly clientId: string;
  }): Promise<void> {
    const now = this.#instant();
    await this.#database.transaction(async (repositories) => {
      await requireHumanAdministrator(repositories, input.actorId);
      const current = await requireManagedClient(repositories, input.clientId);
      await repositories.oauthArtifacts.destroy("Client", input.clientId);
      await repositories.oauthArtifacts.upsert({
        model: REVOKED_CONFIDENTIAL_CLIENT_MODEL,
        id: input.clientId,
        payload: {
          client_id: input.clientId,
          service_account_id: current.accountId!,
          revoked_at: now,
        },
        accountId: current.accountId!,
        createdAt: now,
        updatedAt: now,
        version: 0,
      });
      await repositories.audit.append(
        audit(
          "identity.confidential-client.revoked",
          input.clientId,
          input.actorId,
          now,
          { serviceAccountId: current.accountId! },
          this.#id,
        ),
      );
    });
  }

  public async isClientRevoked(clientId: string): Promise<boolean> {
    return (
      (await this.#database.reads.oauthArtifacts.find(
        REVOKED_CONFIDENTIAL_CLIENT_MODEL,
        clientId,
      )) !== null
    );
  }

  async #resource(
    name: string,
    requestedScopes: readonly string[],
    repositories: IdentityRepositories,
  ): Promise<ServiceAccountResource> {
    const resource = this.#resources.get(name) ?? await this.#findResource?.(name, repositories);
    if (resource === undefined)
      throw new IdentityServiceError(
        "invalid_input",
        "Unknown service-account resource",
      );
    const scopes = new Set(requestedScopes);
    if (
      scopes.size === 0 ||
      scopes.size !== requestedScopes.length ||
      requestedScopes.some((scope) => !resource.scopes.includes(scope))
    )
      throw new IdentityServiceError(
        "invalid_input",
        "Service-account scopes are invalid for the selected resource",
      );
    return resource;
  }

  #secret(): string {
    const value = this.#random(48);
    if (value.length !== 48) throw new TypeError("Invalid random source");
    return value.toString("base64url");
  }

  #instant(): string {
    const value = this.#now();
    if (Number.isNaN(value.getTime())) throw new TypeError("Invalid clock");
    return value.toISOString();
  }
}

export const createServiceAccountService = (
  database: IdentityDatabaseAdapter,
  options: ServiceAccountServiceOptions,
) => new ServiceAccountService(database, options);

async function requireHumanAdministrator(
  repositories: IdentityRepositories,
  actorId: UserId,
): Promise<void> {
  const actor = await repositories.users.findById(actorId);
  const assignment = await repositories.administratorAssignments.findByUserId(actorId);
  if (
    actor?.kind !== "human" ||
    actor.status !== "active" ||
    !isActiveIdentityAdministratorAssignment(assignment)
  )
    throw new IdentityServiceError(
      "forbidden",
      "An active human Identity administrator is required",
    );
}

async function requireServiceAccount(
  repositories: IdentityRepositories,
  userId: UserId,
): Promise<IdentityUser> {
  const user = await repositories.users.findById(userId);
  if (user?.kind !== "service")
    throw new IdentityServiceError("not_found", "Service account not found");
  return user;
}

async function requireActiveServiceAccount(
  repositories: IdentityRepositories,
  userId: UserId,
): Promise<IdentityUser> {
  const user = await requireServiceAccount(repositories, userId);
  if (user.status !== "active")
    throw new IdentityServiceError(
      "not_found",
      "Active service account not found",
    );
  return user;
}

async function requireManagedClient(
  repositories: IdentityRepositories,
  clientId: string,
): Promise<OAuthArtifact> {
  const client = await repositories.oauthArtifacts.find("Client", clientId);
  if (
    client === null ||
    client.accountId === undefined ||
    client.payload.managed_by !== "identity-management"
  )
    throw new IdentityServiceError(
      "not_found",
      "Confidential client not found",
    );
  return client;
}

function managedClient(
  artifact: OAuthArtifact,
): ManagedConfidentialClient {
  const payload = artifact.payload as Record<string, unknown>;
  return {
    clientId: artifact.id,
    clientName: stringField(payload.client_name),
    serviceAccountId: artifact.accountId!,
    resource: stringField(payload.allowed_resource),
    scopes: stringField(payload.scope).split(/\s+/u).filter(Boolean),
    createdAt: artifact.createdAt,
    updatedAt: artifact.updatedAt,
    version: artifact.version,
  };
}

function clientArtifact(input: {
  readonly clientId: string;
  readonly clientSecret: string;
  readonly clientName: string;
  readonly serviceAccountId: UserId;
  readonly resource: string;
  readonly scopes: readonly string[];
  readonly now: string;
}): OAuthArtifact {
  return {
    model: "Client",
    id: input.clientId,
    payload: {
      client_id: input.clientId,
      client_secret: storedClientSecret(input.clientSecret),
      client_secret_expires_at: 0,
      client_name: input.clientName,
      token_endpoint_auth_method: "client_secret_basic",
      grant_types: ["client_credentials"],
      response_types: [],
      scope: input.scopes.join(" "),
      service_account_id: input.serviceAccountId,
      allowed_resource: input.resource,
      managed_by: "identity-management",
    },
    accountId: input.serviceAccountId,
    createdAt: input.now,
    updatedAt: input.now,
    version: 0,
  };
}

function normalizeDisplayName(value: string): string {
  const result = value.normalize("NFKC").trim();
  if (result.length < 1 || result.length > 100 || /\p{Cc}/u.test(result))
    throw new IdentityServiceError("invalid_input", "Invalid display name");
  return result;
}

function normalizeClientName(value: string): string {
  const result = value.normalize("NFKC").trim();
  if (result.length < 1 || result.length > 200 || /\p{Cc}/u.test(result))
    throw new IdentityServiceError("invalid_input", "Invalid client name");
  return result;
}

function stringField(value: unknown): string {
  return typeof value === "string" ? value : "";
}

function audit(
  type: string,
  subjectId: string,
  actorId: UserId,
  occurredAt: string,
  data: JsonObject,
  randomId: () => string,
): IdentityAuditEvent {
  return {
    id: identityId<"audit-event">(
      `aud_${randomId().replaceAll("-", "_")}`,
    ),
    type,
    actorId,
    subjectId,
    occurredAt,
    data,
  };
}

function view(user: IdentityUser): IdentityUserView {
  return {
    id: user.id,
    login: user.normalizedLogin,
    displayName: user.displayName,
    status: user.status,
    kind: user.kind,
    createdAt: user.createdAt,
    updatedAt: user.updatedAt,
    version: user.version,
  };
}
