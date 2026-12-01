import { randomUUID } from "node:crypto";
import {
  IdentityAlreadyExistsError,
  identityId,
  resourceAccessMigrationMarker,
  isActiveIdentityAdministratorAssignment,
  type IdentityDatabaseAdapter,
  type IdentityRepositories,
  type JsonObject,
  type OAuthArtifact,
  type UserId,
} from "@nightmoss-identity/identity-core";
import { IdentityServiceError } from "@nightmoss-identity/identity-services";
import {
  ADMIN_CLI_CLIENT_ID,
  ADMIN_WEB_CLIENT_ID,
  ConfigurationError,
  MANAGEMENT_AUDIENCE,
  MANAGEMENT_SCOPES,
  managementResource,
  parseClients,
  parseResources,
  type ClientConfig,
  type IdentityServerConfig,
  type ResourceConfig,
} from "./config.js";

const RESOURCE = "ManagedResource";
type AccessMode = "all-people" | "assigned";
const CONFIGURED_NAME = "ConfiguredResourceName";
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
const invalid = (message: string) =>
  new IdentityServiceError("invalid_input", message);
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

const parse = <T>(parser: (value: unknown) => T[], value: unknown): T => {
  try {
    return parser([value])[0]!;
  } catch (error) {
    if (error instanceof ConfigurationError) throw invalid(error.message);
    throw error;
  }
};

const list = async (
  repositories: IdentityRepositories,
  model: string,
): Promise<OAuthArtifact[]> => {
  const artifacts: OAuthArtifact[] = [];
  let after: string | undefined;
  do {
    const page = await repositories.oauthArtifacts.listByModel(model, {
      limit: 200,
      ...(after === undefined ? {} : { after }),
    });
    artifacts.push(...page.items);
    after = page.nextCursor;
  } while (after !== undefined);
  return artifacts;
};

type Ownership = "configured" | "managed" | "builtin" | "self-registered";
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
  schemes: readonly string[],
): void => {
  for (const value of [
    ...client.redirectUris,
    ...client.postLogoutRedirectUris,
  ]) {
    const url = new URL(value);
    const loopback = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
    const scheme = url.protocol.slice(0, -1);
    const claimedHttps =
      url.protocol === "https:" &&
      (client.applicationType === "web" || !loopback);
    const localHttp =
      client.applicationType === "native" &&
      url.protocol === "http:" &&
      loopback;
    const privateScheme =
      client.applicationType === "native" &&
      ![
        "http",
        "https",
        "data",
        "javascript",
        "vbscript",
        "file",
        "about",
        "blob",
        "ftp",
      ].includes(scheme) &&
      (scheme.includes(".") || schemes.includes(scheme)) &&
      (url.hostname.length > 0 || url.pathname.startsWith("/"));
    if (value.length > 2048 || !(claimedHttps || localHttp || privateScheme))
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

  public async validateConfiguration(): Promise<void> {
    for (const resource of this.#config.resources) {
      if (
        resource.resource === this.#builtinResource.resource ||
        resource.audience === this.#builtinResource.audience
      )
        throw new ConfigurationError(
          "Configured resource collides with the Identity management resource",
        );
      if (await this.#database.reads.oauthArtifacts.find(RESOURCE, resource.name))
        throw new ConfigurationError(`Configured resource "${resource.name}" collides with a managed resource`);
    }
    for (const client of this.#config.clients) {
      if (
        [ADMIN_CLI_CLIENT_ID, ADMIN_WEB_CLIENT_ID].includes(client.clientId) ||
        (await this.#database.reads.oauthArtifacts.find(
          APPLICATION,
          client.clientId,
        )) !== null ||
        (await this.#database.reads.oauthArtifacts.find(
          DYNAMIC_CLIENT,
          client.clientId,
        )) !== null
      )
        throw new ConfigurationError(
          `Configured client "${client.clientId}" collides with an existing application`,
        );
    }
    await this.#database.transaction(async repositories => {
      const store = repositories.oauthArtifacts;
      const now = new Date().toISOString();
      for (const entry of this.#config.resources) {
        // Keep names, audiences and indicators bound to their original resource.
        // A later registration must not inherit another endpoint's human assignments.
        for (const [model, key] of [[CONFIGURED_NAME, entry.name], [RESOURCE_INDICATOR, entry.resource], [RESOURCE_AUDIENCE, entry.audience]] as const) {
          const owner = await store.find(model, key);
          if (!owner) await store.insert(artifact(model, key, { name: entry.name, source: "configured" }, now));
          else if (owner.payload.name !== entry.name || owner.payload.source !== "configured")
            throw new ConfigurationError(`Configured resource "${entry.name}" collides with a previous registration`);
        }
      }
      const marker = resourceAccessMigrationMarker(now);
      if (await store.find(marker.model, marker.id)) return;
      const existing = await list(repositories, RESOURCE);
      for (const name of [...this.#config.resources.map(item => item.name), ...existing.map(item => item.id)]) {
        await store.insert(artifact(POLICY, name, { mode: "all-people" }, now));
      }
      await store.insert(marker);
    });
  }

  public async listResources() {
    const managed = await list(this.#database.reads, RESOURCE);
    return {
      items: [
        { ...this.#builtinResource, source: "builtin" as const },
        ...this.#config.resources.map((resource) => ({
          ...resource,
          source: "configured" as const,
        })),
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
        ...this.#config.clients.map((client) =>
          applicationView(client, "configured"),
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
    const record = await this.#database.reads.oauthArtifacts.findByUid(
      RESOURCE,
      indicator,
    );
    return record === null ? undefined : recordPayload<ResourceConfig>(record);
  }

  public async resourceByName(
    name: string,
    repositories = this.#database.reads,
  ): Promise<ResourceConfig | undefined> {
    const configured = this.#config.resources.find(
      (resource) => resource.name === name,
    );
    if (configured !== undefined) return configured;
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
    const resource = this.#config.resources.find(item => item.resource === indicator) ?? await this.resourceByIndicator(indicator);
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
    return { items: await Promise.all(resources.map(async ({ name }) => ({
      name, mode: await this.#mode(name),
      assigned: await this.#database.reads.oauthArtifacts.find(MEMBERS(name), userId) !== null,
    }))) };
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
    if (record) return recordPayload<BrandingPayload>(record);
    const defaults = this.#config.loginBranding?.get(id);
    return {
      ...(defaults?.accentColor === undefined ? {} : { accentColor: defaults.accentColor }),
      ...(defaults?.logoPng === undefined ? {} : { logoPngBase64: defaults.logoPng.toString("base64") }),
    };
  }

  public async setApplicationBranding(actor: UserId, id: string, value?: BrandingPayload) {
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
      const reserved = [this.#builtinResource, ...this.#config.resources];
      if (reserved.some((resource) => resource.name === id) || await repositories.oauthArtifacts.find(CONFIGURED_NAME, id)) throw readOnly();
      const { current, prior } = await this.#prior<ResourceConfig>(
        repositories,
        RESOURCE,
        id,
        name !== undefined,
        values.version,
      );
      const { version: _version, ...fields } = values;
      const resource = parse(parseResources, { ...prior, ...fields, name: id });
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
        reserved.some(
          (entry) =>
            entry.resource === resource.resource ||
            entry.audience === resource.audience,
        )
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
        this.#config.clients.some((client) => client.clientId === id) ||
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
      const client = parse(parseClients, {
        ...prior,
        ...fields,
        clientId: id,
        secretHash:
          secretHash === null ? undefined : (secretHash ?? prior?.secretHash),
      });
      validateRedirects(client, this.#config.nativeRedirectSchemes);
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
        const actor = await repositories.users.findById(actorId);
        const assignment =
          await repositories.administratorAssignments.findByUserId(actorId);
        if (
          actor?.kind !== "human" ||
          actor.status !== "active" ||
          !isActiveIdentityAdministratorAssignment(assignment)
        )
          throw new IdentityServiceError(
            "forbidden",
            "An active human administrator is required",
          );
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
