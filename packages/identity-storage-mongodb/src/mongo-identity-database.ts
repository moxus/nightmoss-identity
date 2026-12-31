import {
  resourceAccessMigrationMarker,
  decodePageCursor,
  IdentityAlreadyExistsError,
  IdentityConflictError,
  IdentityNotFoundError,
  IdentityStorageError,
  type BrowserSession,
  type IdentityAdministratorAssignment,
  type IdentityAuditEvent,
  type IdentityDatabaseAdapter,
  type IdentityRepositories,
  type IdentityUser,
  type OAuthArtifact,
  type Page,
  type PageRequest,
  type PasswordCredential,
  type SetupRecoveryCredential,
} from "@nightmoss-identity/identity-core";
import {
  MongoClient,
  MongoServerError,
  type ClientSession,
  type Collection,
  type Db,
  type Document,
} from "mongodb";

export interface MongoIdentityDatabaseOptions {
  readonly databaseName: string;
  readonly uri?: string;
  readonly client?: MongoClient;
  readonly collectionPrefix?: string;
  readonly serverSelectionTimeoutMs?: number;
  /**
   * How long an established connection may stay silent, so that a server that
   * stopped answering is reported. Default 10 seconds unless `uri` sets
   * `socketTimeoutMS`.
   */
  readonly socketTimeoutMs?: number;
}
const logical = [
  "users",
  "administratorAssignments",
  "passwordCredentials",
  "setupCredentials",
  "browserSessions",
  "oauthArtifacts",
  "audit",
] as const;
type Logical = (typeof logical)[number];
export const identityBackupCollections = Object.freeze(logical.map(name => identityCollectionName("identity_", name)));
export class MongoIdentityDatabaseAdapter implements IdentityDatabaseAdapter {
  readonly #client: MongoClient;
  readonly #owns: boolean;
  readonly #name: string;
  readonly #prefix: string;
  #db: Db | undefined;
  #open = false;
  public constructor(options: MongoIdentityDatabaseOptions) {
    if (!/^[A-Za-z0-9_-]{1,63}$/.test(options.databaseName))
      throw new TypeError("Invalid Identity MongoDB database name");
    this.#prefix = options.collectionPrefix ?? "identity_";
    if (!/^[A-Za-z][A-Za-z0-9_]{0,62}$/.test(this.#prefix))
      throw new TypeError("Invalid collection prefix");
    this.#name = options.databaseName;
    if (options.client) {
      this.#client = options.client;
      this.#owns = false;
    } else {
      if (!options.uri) throw new TypeError("uri or client is required");
      this.#client = new MongoClient(options.uri, {
        serverSelectionTimeoutMS: options.serverSelectionTimeoutMs ?? 5000,
        ...(options.socketTimeoutMs === undefined && /[?&]socketTimeoutMS=/iu.test(options.uri)
          ? {}
          : { socketTimeoutMS: options.socketTimeoutMs ?? 10_000 }),
        ...(/[?&]connectTimeoutMS=/iu.test(options.uri) ? {} : { connectTimeoutMS: 5_000 }),
      });
      this.#owns = true;
    }
  }
  public get reads() {
    return repos(this.#require());
  }
  public async initialize() {
    if (this.#open) return;
    if (this.#owns) await this.#client.connect();
    this.#db = this.#client.db(this.#name);
    const users = identityCollectionName(this.#prefix, "users");
    if (!await this.#db.listCollections({ name: users }, { nameOnly: true }).hasNext()) {
      const marker = resourceAccessMigrationMarker();
      const artifacts = this.#db.collection<MongoIdentityDocument>(identityCollectionName(this.#prefix, "oauthArtifacts"));
      await artifacts.updateOne({ _id: key(marker.model, marker.id) }, { $setOnInsert: marker }, { upsert: true });
    }
    await indexes(this.#db, this.#prefix);
    this.#open = true;
  }
  public async transaction<T>(
    work: (repositories: IdentityRepositories) => Promise<T>,
  ): Promise<T> {
    const session = this.#client.startSession();
    try {
      return (await session.withTransaction(
        () => work(repos(this.#require(), session)),
        { readConcern: { level: "snapshot" }, writeConcern: { w: "majority" } },
      )) as T;
    } finally {
      await session.endSession();
    }
  }
  public async close() {
    this.#open = false;
    this.#db = undefined;
    if (this.#owns) await this.#client.close();
  }
  #require() {
    if (!this.#open || !this.#db)
      throw new IdentityStorageError(
        "unavailable",
        "Identity MongoDB is closed",
      );
    return new Context(this.#db, this.#prefix);
  }
}
export function identityCollectionName(prefix: string, name: Logical) {
  if (!logical.includes(name))
    throw new TypeError("Unknown Identity collection");
  return `${prefix}${name}`;
}
type MongoIdentityDocument = Document & { readonly _id: string };
class Context {
  constructor(
    readonly db: Db,
    readonly prefix: string,
  ) {}
  collection(name: Logical): Collection<MongoIdentityDocument> {
    return this.db.collection<MongoIdentityDocument>(
      identityCollectionName(this.prefix, name),
    );
  }
}
const opts = (session?: ClientSession) => (session ? { session } : {});
function repos(
  context: Context,
  session?: ClientSession,
): IdentityRepositories {
  return {
    users: {
      insert: (v) => insert(context.collection("users"), v.id, v, session),
      findById: (id) =>
        find<IdentityUser>(context.collection("users"), id, session),
      findByNormalizedLogin: (l) =>
        findOne(context.collection("users"), { normalizedLogin: l }, session),
      compareAndSet: (v, e) =>
        cas(context.collection("users"), v.id, v, e, session),
      list: (p) => list(context.collection("users"), p, session),
    },
    administratorAssignments: {
      insert: async (v) =>
        stripBootstrap(
          await insert(
            context.collection("administratorAssignments"),
            v.userId,
            withBootstrap(v),
            session,
          ),
        ),
      findByUserId: async (id) => {
        const value = await find<
          IdentityAdministratorAssignment & { bootstrap?: boolean }
        >(context.collection("administratorAssignments"), id, session);
        return value === null ? null : stripBootstrap(value);
      },
      compareAndSet: async (v, e) =>
        stripBootstrap(
          await cas(
            context.collection("administratorAssignments"),
            v.userId,
            withBootstrap(v),
            e,
            session,
          ),
        ),
      list: async (p) => {
        const page = await list<
          IdentityAdministratorAssignment & { bootstrap?: boolean }
        >(
          context.collection("administratorAssignments"),
          p,
          session,
          "assignedAt",
        );
        return { ...page, items: page.items.map(stripBootstrap) };
      },
    },
    passwordCredentials: {
      findByUserId: (id) =>
        find<PasswordCredential>(
          context.collection("passwordCredentials"),
          id,
          session,
        ),
      insert: (v) =>
        insert(context.collection("passwordCredentials"), v.userId, v, session),
      compareAndSet: (v, e) =>
        cas(context.collection("passwordCredentials"), v.userId, v, e, session),
    },
    setupCredentials: {
      insert: (v) =>
        insert(context.collection("setupCredentials"), v.idHash, v, session),
      findByHash: (id) =>
        find<SetupRecoveryCredential>(
          context.collection("setupCredentials"),
          id,
          session,
        ),
      async consume(id, at) {
        const value = await context
          .collection("setupCredentials")
          .findOneAndUpdate(
            {
              _id: id,
              consumedAt: { $exists: false },
              revokedAt: { $exists: false },
              expiresAt: { $gt: at },
            },
            {
              $set: { consumedAt: at },
              $inc: { version: 1 },
            },
            { ...opts(session), returnDocument: "after" },
          );
        return value === null ? null : from<SetupRecoveryCredential>(value);
      },
      async revokeAllForUser(id, at) {
        const values = await context
          .collection("setupCredentials")
          .find(
            {
              userId: id,
              consumedAt: { $exists: false },
              revokedAt: { $exists: false },
            },
            opts(session),
          )
          .toArray();
        for (const raw of values) {
          const value = from<SetupRecoveryCredential>(raw);
          await cas(
            context.collection("setupCredentials"),
            value.idHash,
            { ...value, revokedAt: at, version: value.version + 1 },
            value.version,
            session,
          );
        }
        return values.length;
      },
      listByUser: (id, p) =>
        list<SetupRecoveryCredential>(
          context.collection("setupCredentials"),
          p,
          session,
          "createdAt",
          { userId: id },
        ),
    },
    browserSessions: {
      insert: (v) =>
        insert(context.collection("browserSessions"), v.idHash, v, session),
      findByHash: (id) =>
        find<BrowserSession>(
          context.collection("browserSessions"),
          id,
          session,
        ),
      compareAndSet: (v, e) =>
        cas(context.collection("browserSessions"), v.idHash, v, e, session),
      async revokeAllForUser(id, at) {
        const values = await context
          .collection("browserSessions")
          .find({ userId: id, revokedAt: { $exists: false } }, opts(session))
          .toArray();
        for (const raw of values) {
          const v = from<BrowserSession>(raw);
          await cas(
            context.collection("browserSessions"),
            v.idHash,
            { ...v, revokedAt: at, version: v.version + 1 },
            v.version,
            session,
          );
        }
        return values.length;
      },
    },
    oauthArtifacts: {
      insert: (v) =>
        insert(context.collection("oauthArtifacts"), key(v.model, v.id), v, session),
      listByModel: (model, page) =>
        list<OAuthArtifact>(context.collection("oauthArtifacts"), page, session, "createdAt", { model }),
      upsert: (v) =>
        upsertArtifact(context.collection("oauthArtifacts"), v, session),
      find: (m, id) =>
        findArtifact(context.collection("oauthArtifacts"), m, id, session),
      listByAccount: (id, m, p) =>
        list<OAuthArtifact>(
          context.collection("oauthArtifacts"),
          p,
          session,
          "createdAt",
          { accountId: id, model: m },
        ),
      findByUserCode: (m, c) =>
        findOne(
          context.collection("oauthArtifacts"),
          { model: m, userCode: c },
          session,
        ),
      findByUid: (m, u) =>
        findOne(
          context.collection("oauthArtifacts"),
          { model: m, uid: u },
          session,
        ),
      async consume(m, id, at) {
        const current = await findArtifact(
          context.collection("oauthArtifacts"),
          m,
          id,
          session,
        );
        if (!current || current.consumedAt !== undefined) return null;
        return cas(
          context.collection("oauthArtifacts"),
          key(m, id),
          {
            ...current,
            consumedAt: at,
            updatedAt: at,
            version: current.version + 1,
          },
          current.version,
          session,
        );
      },
      async destroy(m, id) {
        return (
          (
            await context
              .collection("oauthArtifacts")
              .deleteOne({ _id: key(m, id) }, opts(session))
          ).deletedCount === 1
        );
      },
      async revokeByGrantId(g) {
        return (
          await context
            .collection("oauthArtifacts")
            .deleteMany({ grantId: g }, opts(session))
        ).deletedCount;
      },
      async revokeForAccount(id) {
        return (
          await context
            .collection("oauthArtifacts")
            .deleteMany({ accountId: id }, opts(session))
        ).deletedCount;
      },
      async deleteExpired(before) {
        return (
          await context
            .collection("oauthArtifacts")
            .deleteMany({ expiresAt: { $lt: before } }, opts(session))
        ).deletedCount;
      },
    },
    audit: {
      append: (v) => insert(context.collection("audit"), v.id, v, session),
      list: (p) =>
        list<IdentityAuditEvent>(
          context.collection("audit"),
          p,
          session,
          "occurredAt",
          {},
          p.order === "desc" ? -1 : 1,
        ),
    },
  };
}
async function indexes(db: Db, p: string) {
  const artifacts = db.collection(identityCollectionName(p, "oauthArtifacts"));
  await Promise.all([
    db.collection(identityCollectionName(p, "users")).createIndexes([
      { name: "login_unique", key: { normalizedLogin: 1 }, unique: true },
      { name: "users_page", key: { createdAt: 1, _id: 1 } },
    ]),
    db
      .collection(identityCollectionName(p, "administratorAssignments"))
      .createIndexes([
        {
          name: "identity_administrator_bootstrap",
          key: { bootstrap: 1 },
          unique: true,
          sparse: true,
        },
        {
          name: "identity_administrators_page",
          key: { assignedAt: 1, _id: 1 },
        },
      ]),
    db.collection(identityCollectionName(p, "setupCredentials")).createIndexes([
      {
        name: "setup_credentials_user",
        key: { userId: 1, createdAt: 1, _id: 1 },
      },
      { name: "setup_credentials_expiry", key: { expiresAt: 1 } },
    ]),
    db.collection(identityCollectionName(p, "browserSessions")).createIndexes([
      { name: "sessions_user", key: { userId: 1 } },
      { name: "sessions_expiry", key: { expiresAt: 1 } },
    ]),
    artifacts.createIndexes([
      {
        name: "oauth_user_code_present",
        key: { model: 1, userCode: 1 },
        unique: true,
        partialFilterExpression: { userCode: { $exists: true } },
      },
      {
        name: "oauth_uid_present",
        key: { model: 1, uid: 1 },
        unique: true,
        partialFilterExpression: { uid: { $exists: true } },
      },
      { name: "oauth_grant", key: { grantId: 1 } },
      { name: "oauth_account", key: { accountId: 1 } },
    ]),
    db
      .collection(identityCollectionName(p, "audit"))
      .createIndex({ occurredAt: 1, _id: 1 }, { name: "audit_page" }),
  ]);
  // A compound sparse index includes a row when either field exists. Since
  // every artifact has a model, the old indexes also indexed missing values.
  await Promise.all(["oauth_user_code", "oauth_uid"].map(async (name) => {
    try {
      await artifacts.dropIndex(name);
    } catch (error) {
      if (!(error instanceof MongoServerError && error.code === 27)) throw error;
    }
  }));
}
const withBootstrap = (value: IdentityAdministratorAssignment) => ({
  ...value,
  ...(value.assignedBy === undefined ? { bootstrap: true } : {}),
});
const stripBootstrap = <
  T extends IdentityAdministratorAssignment & { bootstrap?: boolean },
>(
  value: T,
): IdentityAdministratorAssignment => {
  const { bootstrap: _bootstrap, ...assignment } = value;
  return assignment as IdentityAdministratorAssignment;
};
const key = (m: string, id: string) => `${m}\u0000${id}`;
const doc = (id: string, v: object): MongoIdentityDocument => ({
  ...v,
  _id: id,
});
const from = <T>(v: MongoIdentityDocument): T => {
  const { _id, ...rest } = v;
  return rest as T;
};
async function insert<T extends object>(
  c: Collection<MongoIdentityDocument>,
  id: string,
  v: T,
  s?: ClientSession,
): Promise<T> {
  try {
    await c.insertOne(doc(id, v), opts(s));
    return v;
  } catch (e) {
    throw translate(e);
  }
}
function translate(e: unknown): unknown {
  return e instanceof MongoServerError && e.code === 11000
    ? new IdentityAlreadyExistsError(undefined, { cause: e })
    : e;
}
async function find<T>(
  c: Collection<MongoIdentityDocument>,
  id: string,
  s?: ClientSession,
): Promise<T | null> {
  const v = await c.findOne({ _id: id }, opts(s));
  return v ? from<T>(v) : null;
}
async function findOne<T>(
  c: Collection<MongoIdentityDocument>,
  filter: Document,
  s?: ClientSession,
): Promise<T | null> {
  const v = await c.findOne(filter, opts(s));
  return v ? from<T>(v) : null;
}
async function cas<T extends object & { readonly version: number }>(
  c: Collection<MongoIdentityDocument>,
  id: string,
  v: T,
  e: number,
  s?: ClientSession,
): Promise<T> {
  if (v.version !== e + 1) throw new IdentityConflictError();
  const result = await c
    .replaceOne({ _id: id, version: e }, doc(id, v), opts(s))
    .catch((error: unknown) => {
      throw translate(error);
    });
  if (result.matchedCount) return v;
  if (
    (await c.findOne({ _id: id }, { ...opts(s), projection: { _id: 1 } })) ===
    null
  )
    throw new IdentityNotFoundError();
  throw new IdentityConflictError();
}
async function upsertArtifact(
  c: Collection<MongoIdentityDocument>,
  v: OAuthArtifact,
  s?: ClientSession,
) {
  const id = key(v.model, v.id);
  const current = await find<OAuthArtifact>(c, id, s);
  const stored = current
    ? { ...v, createdAt: current.createdAt, version: current.version + 1 }
    : v;
  try {
    await c.replaceOne({ _id: id }, doc(id, stored), {
      ...opts(s),
      upsert: true,
    });
  } catch (error) {
    if (error instanceof MongoServerError && error.code === 11000)
      throw new IdentityAlreadyExistsError(undefined, { cause: error });
    throw error;
  }
  return stored;
}
const findArtifact = (
  c: Collection<MongoIdentityDocument>,
  m: string,
  id: string,
  s?: ClientSession,
) => find<OAuthArtifact>(c, key(m, id), s);
async function list<T>(
  c: Collection<MongoIdentityDocument>,
  p: PageRequest,
  s?: ClientSession,
  atField = "createdAt",
  baseFilter: Document = {},
  direction: 1 | -1 = 1,
): Promise<Page<T>> {
  if (p.limit < 1 || p.limit > 200) throw new RangeError("limit");
  const after =
    p.after === undefined ? undefined : decodePageCursor(p.after);
  const comparison = direction === -1 ? "$lt" : "$gt";
  const seek: Document = after
    ? {
        $or: [
          { [atField]: { [comparison]: after.at } },
          { [atField]: after.at, _id: { [comparison]: after.id } },
        ],
      }
    : {};
  const filter: Document =
    Object.keys(baseFilter).length === 0
      ? seek
      : Object.keys(seek).length === 0
        ? baseFilter
        : { $and: [baseFilter, seek] };
  const documents = await c
    .find(filter, opts(s))
    .sort({ [atField]: direction, _id: direction })
    .limit(p.limit + 1)
    .toArray();
  const visible = documents.slice(0, p.limit);
  const items = visible.map(from<T>);
  const last = visible.at(-1);
  return {
    items,
    ...(documents.length > p.limit && last
      ? {
          nextCursor: Buffer.from(
            JSON.stringify({ at: String(last[atField]), id: last._id }),
          ).toString("base64url"),
        }
      : {}),
  };
}
