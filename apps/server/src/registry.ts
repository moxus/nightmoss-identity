import { randomUUID } from "node:crypto";
import {
  IdentityAlreadyExistsError,
  identityId,
  resourceAccessMigrationMarker,
  type IdentityDatabaseAdapter,
  type IdentityRepositories,
  type JsonObject,
  type OAuthArtifact,
  type UserId,
} from "@nightmoss-identity/identity-core";
import { permitsRedirect, type AuthorizationDetail } from "@nightmoss-identity/identity-oidc";
import {
  activeAdministratorAssignment,
  IdentityServiceError,
  requireAdministrator,
} from "@nightmoss-identity/identity-services";
import {
  ADMIN_CLI_CLIENT_ID,
  ADMIN_WEB_CLIENT_ID,
  MANAGEMENT_AUDIENCE,
  MANAGEMENT_SCOPES,
  managementResource,
  type IdentityServerConfig,
} from "./config.js";
import {
  invalid,
  parseApplication,
  parseResource,
  type ClientConfig,
  type ResourceConfig,
} from "./registry-records.js";

const RESOURCE = "ManagedResource";
type AccessMode = "all-people" | "assigned";
const POLICY = "HumanResourcePolicy";
const MEMBERS = (name: string) => "HumanResourceMembers:" + name;
interface BrandingPayload {
  readonly accentColor?: string;
  readonly logoPngBase64?: string;
}
const BRANDING = "ApplicationLoginBranding";
const APPLICATION = "ManagedApplication";
const RESOURCE_AUDIENCE = "ManagedResourceAudience";
const RESOURCE_INDICATOR = "ManagedResourceIndicator";
const DYNAMIC_CLIENT = "Client";
const DCR_ID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/iu;
const RESOURCE_FIELDS = [
  "resource",
  "audience",
  "scopes",
  "serviceAccountScopes",
  "dynamicClientScopes",
  "authorizationDetails",
];
const APPLICATION_FIELDS = [
  "name",
  "applicationType",
  "redirectUris",
  "postLogoutRedirectUris",
  "secretHash",
];

const conflict = () =>
  new IdentityServiceError(
    "conflict",
    "Registry record already exists or changed",
  );
const readOnly = () =>
  new IdentityServiceError("conflict", "Registry record is read-only");
const missing = () =>
  new IdentityServiceError("not_found", "Registry record was not found");

const input = (
  body: unknown,
  fields: readonly string[],
): Record<string, unknown> => {
  if (typeof body !== "object" || body === null || Array.isArray(body))
    throw invalid("Registry record must be a JSON object");
  const values = body as Record<string, unknown>;
  if (
    Object.keys(values).length === 0 ||
    Object.keys(values).some((key) => !fields.includes(key))
  )
    throw invalid("Registry record has missing or unknown fields");
  return values;
};

const list = async (
  repositories: IdentityRepositories,
  model: string,
  accountId?: UserId,
): Promise<OAuthArtifact[]> => {
  const artifacts: OAuthArtifact[] = [];
  let after: string | undefined;
  do {
    const request = { limit: 200, ...(after === undefined ? {} : { after }) };
    const page = await (accountId === undefined
      ? repositories.oauthArtifacts.listByModel(model, request)
      : repositories.oauthArtifacts.listByAccount(accountId, model, request));
    artifacts.push(...page.items);
    after = page.nextCursor;
  } while (after !== undefined);
  return artifacts;
};

interface RefreshTokenPayload {
  readonly clientId: string;
  readonly iat: number;
  readonly exp: number;
  readonly expiresWithSession?: boolean;
  readonly sessionUid?: string;
}
interface GrantPayload {
  readonly clientId: string;
  readonly iat: number;
  readonly exp: number;
  readonly resources?: Readonly<Record<string, string>>;
  readonly rar?: readonly AuthorizationDetail[];
}
const instant = (seconds: number): string => new Date(seconds * 1_000).toISOString();
const isCurrent = (record: OAuthArtifact, now: number): boolean =>
  record.consumedAt === undefined &&
  (record.expiresAt === undefined || Date.parse(record.expiresAt) > now);

type Ownership = "managed" | "builtin" | "self-registered";
const applicationView = (
  { secretHash, ...client }: ClientConfig,
  source: Ownership,
  version?: number,
) => ({
  ...client,
  confidential: secretHash !== undefined,
  source,
  ...(version === undefined ? {} : { version }),
});

const recordPayload = <T>(record: OAuthArtifact): T =>
  record.payload as unknown as T;

const artifact = (
  model: string,
  id: string,
  payload: object,
  timestamp: string,
  uid?: string,
): OAuthArtifact => ({
  model,
  id,
  payload: payload as JsonObject,
  ...(uid === undefined ? {} : { uid }),
  version: 0,
  createdAt: timestamp,
  updatedAt: timestamp,
});

const validateVersion = (version: unknown, current: number): void => {
  if (version === undefined) return;
  if (!Number.isSafeInteger(version) || Number(version) < 0)
    throw invalid("version must be a nonnegative integer");
  if (version !== current) throw conflict();
};

const validateRedirects = (
  client: ClientConfig,
  schemes: ReadonlySet<string>,
): void => {
  for (const value of [
    ...client.redirectUris,
    ...client.postLogoutRedirectUris,
  ]) {
    if (
      value.length > 2048 ||
      !permitsRedirect(new URL(value), client.applicationType, schemes)
    )
      throw invalid(
        "Redirect URIs must be HTTPS, native HTTP loopback, or approved native private-use URIs",
      );
  }
};

export const adminCli = {
  clientId: ADMIN_CLI_CLIENT_ID,
  name: "Nightmoss Identity administration",
  applicationType: "native",
  redirectUris: ["http://127.0.0.1/callback"],
  postLogoutRedirectUris: [],
} as const satisfies ClientConfig;

export const issuerClientMetadata = (client: ClientConfig) => ({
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
});

export class IdentityRegistry {
  readonly #database: IdentityDatabaseAdapter;
  readonly #config: IdentityServerConfig;
  readonly #builtinResource: ResourceConfig;
  readonly #builtinClients: readonly ClientConfig[];

  public constructor(
    database: IdentityDatabaseAdapter,
    config: IdentityServerConfig,
    consoleClient?: ClientConfig,
  ) {
    this.#database = database;
    this.#config = config;
    this.#builtinClients =
      consoleClient === undefined ? [adminCli] : [adminCli, consoleClient];
    this.#builtinResource = {
      name: "identity-management",
      resource: managementResource(config.issuer),
      audience: MANAGEMENT_AUDIENCE,
      scopes: MANAGEMENT_SCOPES,
      serviceAccountScopes: [],
      dynamicClientScopes: [],
    };
  }

  /**
   * Gives resources that existed before per-person access was introduced
   * all-person access, once. New storage carries the marker from the start.
   */
  public async migrateResourceAccess(): Promise<void> {
    await this.#database.transaction(async repositories => {
      const store = repositories.oauthArtifacts;
      const now = new Date().toISOString();
      const marker = resourceAccessMigrationMarker(now);
      if (await store.find(marker.model, marker.id)) return;
      for (const { id } of await list(repositories, RESOURCE))
        await store.insert(artifact(POLICY, id, { mode: "all-people" }, now));
      await store.insert(marker);
    });
  }

  public async listResources() {
    const managed = await list(this.#database.reads, RESOURCE);
    return {
      items: [
        { ...this.#builtinResource, source: "builtin" as const },
        ...managed.map((record) => ({
          ...recordPayload<ResourceConfig>(record),
          source: "managed" as const,
          version: record.version,
        })),
      ],
    };
  }

  public async listApplications() {
    const [managed, registered] = await Promise.all([
      list(this.#database.reads, APPLICATION),
      list(this.#database.reads, DYNAMIC_CLIENT),
    ]);
    return {
      items: [
        ...this.#builtinClients.map((client) =>
          applicationView(client, "builtin"),
        ),
        ...managed.map((record) =>
          applicationView(
            recordPayload<ClientConfig>(record),
            "managed",
            record.version,
          ),
        ),
        ...registered.flatMap((record) => {
          const { payload } = record;
          if (
            payload.managed_by !== undefined ||
            (record.expiresAt !== undefined &&
              Date.parse(record.expiresAt) <= Date.now())
          )
            return [];
          const uris = (value: unknown): string[] =>
            Array.isArray(value)
              ? value.filter((item): item is string => typeof item === "string")
              : [];
          return [
            {
              clientId: record.id,
              name:
                typeof payload.client_name === "string"
                  ? payload.client_name
                  : record.id,
              applicationType:
                payload.application_type === "web" ? "web" : "native",
              redirectUris: uris(payload.redirect_uris),
              postLogoutRedirectUris: uris(payload.post_logout_redirect_uris),
              confidential: false,
              source: "self-registered" as const,
            },
          ];
        }),
      ],
    };
  }

  public async resourceByIndicator(
    indicator: string,
  ): Promise<ResourceConfig | undefined> {
    const { oauthArtifacts } = this.#database.reads;
    const record = await oauthArtifacts.findByUid(RESOURCE, indicator);
    if (record !== null) return recordPayload<ResourceConfig>(record);
    // An earlier URL of a resource stays bound to it.
    const name = (await oauthArtifacts.find(RESOURCE_INDICATOR, indicator))?.payload.name;
    return typeof name === "string" ? this.resourceByName(name) : undefined;
  }

  public async resourceByName(
    name: string,
    repositories = this.#database.reads,
  ): Promise<ResourceConfig | undefined> {
    const record = await repositories.oauthArtifacts.find(RESOURCE, name);
    return record === null ? undefined : recordPayload<ResourceConfig>(record);
  }

  async #mode(name: string, repositories = this.#database.reads): Promise<AccessMode> {
    const policy = await repositories.oauthArtifacts.find(POLICY, name);
    return policy?.payload.mode === "all-people" ? "all-people" : "assigned";
  }

  async #requireResource(name: string, repositories = this.#database.reads) {
    if (name === this.#builtinResource.name) throw readOnly();
    if (!await this.resourceByName(name, repositories)) throw missing();
  }

  async #requirePerson(userId: UserId, repositories = this.#database.reads) {
    if ((await repositories.users.findById(userId))?.kind !== "human")
      throw new IdentityServiceError("not_found", "Person was not found");
  }

  public async canAccessResource(userId: string, indicator: string): Promise<boolean> {
    if (indicator === this.#builtinResource.resource) return true; // Management API checks the live administrator role.
    const resource = await this.resourceByIndicator(indicator);
    if (!resource) return false;
    return await this.#mode(resource.name) === "all-people" ||
      await this.#database.reads.oauthArtifacts.find(MEMBERS(resource.name), userId) !== null;
  }

  public async resourceAccess(name: string) {
    await this.#requireResource(name);
    const members = await list(this.#database.reads, MEMBERS(name));
    return { mode: await this.#mode(name), userIds: members.map(record => record.id) };
  }

  public async personAccess(userId: UserId) {
    await this.#requirePerson(userId);
    const { items } = await this.listResources();
    const resources = items.filter(item => item.source !== "builtin");
    const assignments = await Promise.all(resources.map(async ({ name }) => ({
      name, mode: await this.#mode(name),
      assigned: await this.#database.reads.oauthArtifacts.find(MEMBERS(name), userId) !== null,
    })));
    // The administrator role, not an assignment, opens the management API.
    const builtin = await activeAdministratorAssignment(this.#database.reads, userId) !== null
      ? [{ name: this.#builtinResource.name, mode: "administrator" as const, assigned: false }]
      : [];
    return { items: [...builtin, ...assignments] };
  }

  /**
   * Sign-ins that can still renew their tokens. Each has its own grant; the
   * unused refresh token tells when it was last used.
   */
  public async connections(userId: UserId) {
    await this.#requirePerson(userId);
    const reads = this.#database.reads;
    const now = Date.now();
    const [grants, tokens, applications, { items: resources }] = await Promise.all([
      list(reads, "Grant", userId),
      list(reads, "RefreshToken", userId),
      this.listApplications(),
      this.listResources(),
    ]);
    const sessions = new Map<string, Promise<OAuthArtifact | null>>();
    const sessionOf = (uid: string) => {
      const session = sessions.get(uid) ?? reads.oauthArtifacts.findByUid("Session", uid);
      sessions.set(uid, session);
      return session;
    };
    const newest = new Map<string, RefreshTokenPayload>();
    for (const token of tokens) {
      const payload = recordPayload<RefreshTokenPayload>(token);
      if (token.grantId === undefined || !isCurrent(token, now)) continue;
      if (payload.expiresWithSession === true) {
        // Without offline access a token needs its browser session, and only
        // the grant that session currently has for the application.
        const session = await sessionOf(payload.sessionUid ?? "");
        const authorizations = session?.payload.authorizations as
          | Readonly<Record<string, { readonly grantId?: string }>>
          | undefined;
        if (
          session === null || !isCurrent(session, now) ||
          session.payload.accountId !== userId ||
          authorizations?.[payload.clientId]?.grantId !== token.grantId
        )
          continue;
      }
      if (payload.iat >= (newest.get(token.grantId)?.iat ?? 0)) newest.set(token.grantId, payload);
    }
    const names = new Map(applications.items.map(({ clientId, name }) => [clientId, name]));
    const nameOf = async (indicator: string) =>
      resources.find((item) => item.resource === indicator)?.name ??
      (await this.resourceByIndicator(indicator))?.name;
    const items = await Promise.all(grants.flatMap((grant) => {
      const token = newest.get(grant.id);
      if (token === undefined || !isCurrent(grant, now)) return [];
      const { clientId, iat, exp, resources: granted = {}, rar = [] } = recordPayload<GrantPayload>(grant);
      return [(async () => ({
        id: grant.id,
        clientId,
        clientName: names.get(clientId) ?? clientId,
        resources: await Promise.all(Object.entries(granted).map(async ([resource, scope]) => {
          const name = await nameOf(resource);
          // Scopes and selection may name different URLs of one resource.
          const same = await Promise.all(rar.map(async ({ locations: [location = ""] }) =>
            location === resource || (name !== undefined && await nameOf(location) === name)));
          return {
            ...(name === undefined ? {} : { name }),
            resource,
            scopes: scope.split(" "),
            authorizationDetails: rar
              .filter((_, index) => same[index])
              .map(({ type, identifier, actions }) => ({ type, identifier, actions })),
          };
        })),
        createdAt: instant(iat),
        lastUsedAt: instant(token.iat),
        expiresAt: instant(Math.min(token.exp, exp)),
        endsAt: instant(exp),
      }))()];
    }));
    return { items: items.sort((a, b) => b.lastUsedAt.localeCompare(a.lastUsedAt)) };
  }

  /** No new tokens for this connection. Others of the same application stay. */
  public async endConnection(actor: UserId, userId: UserId, id: string): Promise<void> {
    await this.#write(actor, async (repositories, now) => {
      const store = repositories.oauthArtifacts;
      const grant = await store.find("Grant", id);
      if (grant === null || grant.accountId !== userId)
        throw new IdentityServiceError("not_found", "Connection was not found");
      await store.revokeByGrantId(id);
      await store.destroy("Grant", id);
      await repositories.audit.append({
        id: identityId<"audit-event">(randomUUID()), actorId: actor, subjectId: userId,
        type: "identity.connection.ended", occurredAt: now,
        data: { clientId: recordPayload<GrantPayload>(grant).clientId, connection: id },
      });
    });
  }

  public async setAccessMode(actor: UserId, name: string, mode: unknown) {
    if (mode !== "assigned" && mode !== "all-people") throw invalid("Choose assigned or all-people");
    await this.#write(actor, async (repositories, now) => {
      await this.#requireResource(name, repositories);
      if (await this.#mode(name, repositories) === mode) return;
      await repositories.oauthArtifacts.upsert(artifact(POLICY, name, { mode }, now));
      await repositories.audit.append({
        id: identityId<"audit-event">(randomUUID()), actorId: actor, subjectId: name,
        type: "identity.resource.access.policy", occurredAt: now, data: { mode },
      });
    });
    return { mode };
  }

  public async setAssignment(actor: UserId, name: string, userId: UserId, assigned: boolean) {
    await this.#write(actor, async (repositories, now) => {
      await this.#requireResource(name, repositories);
      await this.#requirePerson(userId, repositories);
      const store = repositories.oauthArtifacts;
      const model = MEMBERS(name);
      if (assigned) {
        if (await store.find(model, userId)) return;
        await store.insert(artifact(model, userId, {}, now));
      } else if (!await store.destroy(model, userId)) return;
      await repositories.audit.append({
        id: identityId<"audit-event">(randomUUID()), actorId: actor, subjectId: userId,
        type: assigned ? "identity.resource.access.granted" : "identity.resource.access.revoked",
        occurredAt: now, data: { resource: name },
      });
    });
    return { assigned };
  }

  public async applicationBranding(id: string): Promise<BrandingPayload> {
    const record = await this.#database.reads.oauthArtifacts.find(BRANDING, id);
    return record === null ? {} : recordPayload<BrandingPayload>(record);
  }

  public async setApplicationBranding(actor: UserId, id: string, value?: BrandingPayload) {
    if (value?.accentColor !== undefined && !/^#[0-9a-f]{6}$/iu.test(value.accentColor))
      throw invalid("accentColor must be a six-digit hex color");
    const encoded = value?.logoPngBase64;
    if (encoded !== undefined) {
      const png = Buffer.from(encoded, "base64");
      if (png.length > 65536 || png.toString("base64") !== encoded ||
          !png.subarray(0, 8).equals(Buffer.from("89504e470d0a1a0a", "hex")))
        throw invalid("logoPngBase64 must contain a base64-encoded PNG of at most 64 KiB");
    }
    await this.#write(actor, async (repositories, now) => {
      if (value === undefined) {
        if (!await repositories.oauthArtifacts.destroy(BRANDING, id)) return;
      } else {
        await repositories.oauthArtifacts.upsert(artifact(BRANDING, id, value, now));
      }
      await repositories.audit.append({
        id: identityId<"audit-event">(randomUUID()), actorId: actor, subjectId: id,
        type: value === undefined ? "identity.application.branding.reset" : "identity.application.branding.updated",
        occurredAt: now, data: {},
      });
    });
  }

  public async applicationById(id: string): Promise<ClientConfig | undefined> {
    const record = await this.#database.reads.oauthArtifacts.find(
      APPLICATION,
      id,
    );
    return record === null ? undefined : recordPayload<ClientConfig>(record);
  }

  public async saveResource(actorId: UserId, body: unknown, name?: string) {
    const values = input(
      body,
      name === undefined
        ? ["name", ...RESOURCE_FIELDS]
        : ["version", ...RESOURCE_FIELDS],
    );
    return this.#write(actorId, async (repositories, now) => {
      const id = name ?? values.name;
      if (typeof id !== "string") throw invalid("name is required");
      const builtin = this.#builtinResource;
      if (id === builtin.name) throw readOnly();
      const { current, prior } = await this.#prior<ResourceConfig>(
        repositories,
        RESOURCE,
        id,
        name !== undefined,
        values.version,
      );
      const { version: _version, ...fields } = values;
      const resource = parseResource(
        { ...prior, ...fields, name: id },
        new URL(this.#config.issuer).protocol === "http:",
      );
      if (new URL(resource.resource).href.includes("#"))
        throw invalid("Resource URL cannot contain a fragment");
      if (resource.audience.length > 2048 || resource.resource.length > 2048)
        throw invalid(
          "Resource URL and audience cannot exceed 2048 characters",
        );
      if (
        new Set(resource.scopes).size !== resource.scopes.length ||
        new Set(resource.serviceAccountScopes).size !==
          resource.serviceAccountScopes.length ||
        new Set(resource.dynamicClientScopes).size !==
          resource.dynamicClientScopes.length
      )
        throw invalid("Resource scopes must be unique");
      if (
        builtin.resource === resource.resource ||
        builtin.audience === resource.audience
      )
        throw conflict();
      // Keep previous identifiers bound to their original resource. Existing
      // tokens and service-account credentials may still refer to them.
      for (const [model, identifier, previous] of [
        [RESOURCE_AUDIENCE, resource.audience, prior?.audience],
        [RESOURCE_INDICATOR, resource.resource, prior?.resource],
      ] as const) {
        if (identifier === previous) continue;
        const owner = await repositories.oauthArtifacts.find(model, identifier);
        if (owner === null)
          await repositories.oauthArtifacts.insert(
            artifact(model, identifier, { name: id }, now),
          );
        else if (owner.payload.name !== id) throw conflict();
      }
      const record = artifact(RESOURCE, id, resource, now, resource.resource);
      const stored = await this.#persist(
        repositories,
        actorId,
        current,
        record,
        "resource",
      );
      return {
        ...resource,
        source: "managed" as const,
        version: stored.version,
      };
    });
  }

  public async saveApplication(
    actorId: UserId,
    body: unknown,
    clientId?: string,
  ) {
    const values = input(
      body,
      clientId === undefined
        ? ["clientId", ...APPLICATION_FIELDS]
        : ["version", ...APPLICATION_FIELDS],
    );
    return this.#write(actorId, async (repositories, now) => {
      const id = clientId ?? values.clientId;
      if (typeof id !== "string") throw invalid("clientId is required");
      if (
        [ADMIN_CLI_CLIENT_ID, ADMIN_WEB_CLIENT_ID].includes(id) ||
        (await repositories.oauthArtifacts.find(DYNAMIC_CLIENT, id)) !== null
      )
        throw readOnly();
      if (DCR_ID.test(id))
        throw invalid("UUID client IDs are reserved for dynamic registration");
      const { current, prior } = await this.#prior<ClientConfig>(
        repositories,
        APPLICATION,
        id,
        clientId !== undefined,
        values.version,
      );
      const { version: _version, secretHash, ...fields } = values;
      const client = parseApplication({
        ...prior,
        ...fields,
        clientId: id,
        secretHash:
          secretHash === null ? undefined : (secretHash ?? prior?.secretHash),
      });
      validateRedirects(client, new Set(this.#config.nativeRedirectSchemes));
      const stored = await this.#persist(
        repositories,
        actorId,
        current,
        artifact(APPLICATION, id, client, now),
        "application",
      );
      return applicationView(client, "managed", stored.version);
    });
  }

  async #write<T>(
    actorId: UserId,
    write: (repositories: IdentityRepositories, now: string) => Promise<T>,
  ): Promise<T> {
    try {
      return await this.#database.transaction(async (repositories) => {
        await requireAdministrator(repositories, actorId);
        return write(repositories, new Date().toISOString());
      });
    } catch (error) {
      if (error instanceof IdentityAlreadyExistsError) throw conflict();
      throw error;
    }
  }

  async #prior<T>(
    repositories: IdentityRepositories,
    model: string,
    id: string,
    updating: boolean,
    version: unknown,
  ) {
    const current = await repositories.oauthArtifacts.find(model, id);
    if (updating && current === null) throw missing();
    if (!updating && current !== null) throw conflict();
    if (current !== null) validateVersion(version, current.version);
    return {
      current,
      prior: current === null ? undefined : recordPayload<T>(current),
    };
  }

  async #persist(
    repositories: IdentityRepositories,
    actorId: UserId,
    current: OAuthArtifact | null,
    record: OAuthArtifact,
    entity: "resource" | "application",
  ): Promise<OAuthArtifact> {
    const stored =
      current === null
        ? await repositories.oauthArtifacts.insert(record)
        : await repositories.oauthArtifacts.upsert(record);
    await repositories.audit.append({
      id: identityId<"audit-event">(randomUUID()),
      actorId,
      subjectId: record.id,
      type: `identity.${entity}.${current === null ? "created" : "updated"}`,
      occurredAt: record.updatedAt,
      data: { version: stored.version },
    });
    return stored;
  }
}
