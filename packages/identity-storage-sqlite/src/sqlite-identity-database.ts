import { mkdir } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  resourceAccessMigrationMarker,
  IdentityAlreadyExistsError,
  IdentityConflictError,
  IdentityNotFoundError,
  IdentityStorageError,
  type BrowserSession,
  type IdentityAdministratorAssignment,
  type IdentityAuditEvent,
  type IdentityDatabaseAdapter,
  type IdentityRepositories,
  type IdentityStorageHealth,
  type IdentityUser,
  type OAuthArtifact,
  type Page,
  type PageRequest,
  type PasswordCredential,
  type SetupRecoveryCredential,
  type UserId,
} from "@nightmoss-identity/identity-core";

const SCHEMA_VERSION = 2;
class Mutex {
  #tail = Promise.resolve();
  async run<T>(work: () => Promise<T>): Promise<T> {
    const before = this.#tail;
    let release!: () => void;
    this.#tail = new Promise<void>((r) => {
      release = r;
    });
    await before;
    try {
      return await work();
    } finally {
      release();
    }
  }
}
type Exec = <T>(work: (db: DatabaseSync) => T) => Promise<T>;

export class SqliteIdentityDatabaseAdapter implements IdentityDatabaseAdapter {
  readonly #file: string;
  readonly #mutex = new Mutex();
  #db: DatabaseSync | undefined;
  #closing = false;
  public constructor(file: string) {
    this.#file = resolve(file);
  }
  public get reads(): IdentityRepositories {
    return repositories((work) =>
      this.#mutex.run(async () => work(this.#require())),
    );
  }
  public async initialize(): Promise<void> {
    if (this.#db !== undefined) return;
    await mkdir(dirname(this.#file), { recursive: true });
    const db = new DatabaseSync(this.#file);
    db.exec(
      "PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON; PRAGMA synchronous=FULL; PRAGMA busy_timeout=5000",
    );
    migrate(db);
    this.#db = db;
    this.#closing = false;
  }
  public async health(): Promise<IdentityStorageHealth> {
    try {
      this.#require().prepare("SELECT 1").get();
      return { status: "healthy", checkedAt: new Date().toISOString() };
    } catch {
      return { status: "unhealthy", checkedAt: new Date().toISOString() };
    }
  }
  public async transaction<T>(
    work: (repositories: IdentityRepositories) => Promise<T>,
  ): Promise<T> {
    return this.#mutex.run(async () => {
      const db = this.#require();
      db.exec("BEGIN IMMEDIATE");
      try {
        const result = await work(
          repositories(async (operation) => operation(db)),
        );
        db.exec("COMMIT");
        return result;
      } catch (error) {
        try {
          db.exec("ROLLBACK");
        } catch {}
        throw translate(error);
      }
    });
  }
  public async close(): Promise<void> {
    if (this.#closing) return;
    this.#closing = true;
    await this.#mutex.run(async () => {
      this.#db?.close();
      this.#db = undefined;
    });
  }
  #require(): DatabaseSync {
    if (this.#db === undefined || this.#closing)
      throw new IdentityStorageError(
        "unavailable",
        "Identity SQLite database is closed",
      );
    return this.#db;
  }
}

function repositories(execute: Exec): IdentityRepositories {
  return {
    users: {
      insert: (v) =>
        execute((db) =>
          insert(
            db,
            "users",
            v.id,
            v,
            v.createdAt,
            v.version,
            v.normalizedLogin,
          ),
        ),
      findById: (id) => execute((db) => find<IdentityUser>(db, "users", id)),
      findByNormalizedLogin: (login) =>
        execute((db) => findNatural<IdentityUser>(db, "users", login)),
      compareAndSet: (v, e) =>
        execute((db) => cas(db, "users", v.id, v, e, v.normalizedLogin)),
      list: (p) => execute((db) => list<IdentityUser>(db, "users", p)),
    },
    administratorAssignments: {
      insert: (v) =>
        execute((db) =>
          insert(
            db,
            "identity_administrator_assignments",
            v.userId,
            v,
            v.assignedAt,
            v.version,
            v.assignedBy === undefined ? "bootstrap" : undefined,
          ),
        ),
      findByUserId: (id) =>
        execute((db) =>
          find<IdentityAdministratorAssignment>(
            db,
            "identity_administrator_assignments",
            id,
          ),
        ),
      compareAndSet: (v, e) =>
        execute((db) =>
          cas(
            db,
            "identity_administrator_assignments",
            v.userId,
            v,
            e,
          ),
        ),
      list: (p) =>
        execute((db) =>
          list<IdentityAdministratorAssignment>(
            db,
            "identity_administrator_assignments",
            p,
          ),
        ),
    },
    passwordCredentials: {
      findByUserId: (id) =>
        execute((db) =>
          find<PasswordCredential>(db, "password_credentials", id),
        ),
      insert: (v) =>
        execute((db) =>
          insert(db, "password_credentials", v.userId, v, undefined, v.version),
        ),
      compareAndSet: (v, e) =>
        execute((db) => cas(db, "password_credentials", v.userId, v, e)),
    },
    setupCredentials: {
      insert: (v) => execute((db) => insertSetupCredential(db, v)),
      findByHash: (id) =>
        execute((db) =>
          find<SetupRecoveryCredential>(db, "setup_credentials", id),
        ),
      consume: (id, at) =>
        execute((db) => consumeSetupCredential(db, id, at)),
      revokeAllForUser: (id, at) =>
        execute((db) => revokeSetupCredentials(db, id, at)),
      listByUser: (id, p) =>
        execute((db) => listSetupCredentials(db, id, p)),
    },
    browserSessions: {
      insert: (v) => execute((db) => insertSession(db, v)),
      findByHash: (id) =>
        execute((db) => find<BrowserSession>(db, "browser_sessions", id)),
      compareAndSet: (v, e) =>
        execute((db) => {
          const saved = cas(db, "browser_sessions", v.idHash, v, e);
          db.prepare(
            "UPDATE browser_sessions SET user_id=?, expires_at=?, revoked_at=? WHERE id=?",
          ).run(v.userId, v.expiresAt, v.revokedAt ?? null, v.idHash);
          return saved;
        }),
      revokeAllForUser: (id, at) =>
        execute((db) => {
          const rows = db
            .prepare(
              "SELECT json FROM browser_sessions WHERE user_id=? AND revoked_at IS NULL",
            )
            .all(id) as { json: string }[];
          for (const row of rows) {
            const v = parse<BrowserSession>(row.json);
            const next = { ...v, revokedAt: at, version: v.version + 1 };
            cas(db, "browser_sessions", v.idHash, next, v.version);
            db.prepare(
              "UPDATE browser_sessions SET revoked_at=? WHERE id=?",
            ).run(at, v.idHash);
          }
          return rows.length;
        }),
    },
    oauthArtifacts: {
      insert: (v) => execute((db) => upsertArtifact(db, v, false)),
      upsert: (v) => execute((db) => upsertArtifact(db, v)),
      listByModel: (m, p) => execute((db) => listArtifacts(db, m, p)),
      find: (m, id) => execute((db) => findArtifact(db, m, id)),
      listByAccount: (id, m, p) =>
        execute((db) => listArtifacts(db, m, p, id)),
      findByUserCode: (m, c) =>
        execute((db) => findArtifactIndex(db, "model=? AND user_code=?", m, c)),
      findByUid: (m, u) =>
        execute((db) => findArtifactIndex(db, "model=? AND uid=?", m, u)),
      consume: (m, id, at) =>
        execute((db) => {
          const v = findArtifact(db, m, id);
          if (v === null || v.consumedAt !== undefined) return null;
          const next = {
            ...v,
            consumedAt: at,
            updatedAt: at,
            version: v.version + 1,
          };
          const result = db.prepare(
            "UPDATE oauth_artifacts SET json=?,consumed_at=?,updated_at=?,version=? WHERE model=? AND id=? AND version=? AND consumed_at IS NULL",
          ).run(JSON.stringify(next), at, at, next.version, m, id, v.version);
          return result.changes === 1 ? next : null;
        }),
      destroy: (m, id) =>
        execute(
          (db) =>
            Number(
              db
                .prepare("DELETE FROM oauth_artifacts WHERE model=? AND id=?")
                .run(m, id).changes,
            ) > 0,
        ),
      revokeByGrantId: (g) =>
        execute((db) =>
          Number(
            db.prepare("DELETE FROM oauth_artifacts WHERE grant_id=?").run(g)
              .changes,
          ),
        ),
      revokeForAccount: (id) =>
        execute((db) =>
          Number(
            db
              .prepare("DELETE FROM oauth_artifacts WHERE account_id=?")
              .run(id).changes,
          ),
        ),
      deleteExpired: (before) =>
        execute((db) =>
          Number(
            db
              .prepare(
                "DELETE FROM oauth_artifacts WHERE expires_at IS NOT NULL AND expires_at<?",
              )
              .run(before).changes,
          ),
        ),
    },
    audit: {
      append: (v) =>
        execute((db) => insert(db, "identity_audit", v.id, v, v.occurredAt)),
      list: (p) =>
        execute((db) =>
          list<IdentityAuditEvent>(db, "identity_audit", p, p.order === "desc"),
        ),
    },
  };
}
function migrate(db: DatabaseSync) {
  const version = Number(
    db.prepare("PRAGMA user_version").get()?.user_version ?? 0,
  );
  if (version > SCHEMA_VERSION)
    throw new IdentityStorageError(
      "unsupported_version",
      "Identity schema is newer than this binary",
    );
  if (version === 0) {
    db.exec(`BEGIN IMMEDIATE;
CREATE TABLE IF NOT EXISTS users(id TEXT PRIMARY KEY,json TEXT NOT NULL,created_at TEXT,natural_key TEXT UNIQUE,version INTEGER);
CREATE TABLE IF NOT EXISTS password_credentials(id TEXT PRIMARY KEY,json TEXT NOT NULL,created_at TEXT,natural_key TEXT UNIQUE,version INTEGER);
CREATE TABLE IF NOT EXISTS browser_sessions(id TEXT PRIMARY KEY,json TEXT NOT NULL,created_at TEXT,natural_key TEXT UNIQUE,version INTEGER,user_id TEXT,expires_at TEXT,revoked_at TEXT);
CREATE INDEX IF NOT EXISTS browser_sessions_user ON browser_sessions(user_id); CREATE INDEX IF NOT EXISTS browser_sessions_expiry ON browser_sessions(expires_at);
CREATE TABLE IF NOT EXISTS oauth_artifacts(model TEXT NOT NULL,id TEXT NOT NULL,json TEXT NOT NULL,expires_at TEXT,consumed_at TEXT,grant_id TEXT,user_code TEXT,uid TEXT,account_id TEXT,created_at TEXT NOT NULL,updated_at TEXT NOT NULL,version INTEGER NOT NULL,PRIMARY KEY(model,id));
CREATE UNIQUE INDEX IF NOT EXISTS oauth_user_code ON oauth_artifacts(model,user_code) WHERE user_code IS NOT NULL; CREATE UNIQUE INDEX IF NOT EXISTS oauth_uid ON oauth_artifacts(model,uid) WHERE uid IS NOT NULL; CREATE INDEX IF NOT EXISTS oauth_grant ON oauth_artifacts(grant_id);
CREATE INDEX IF NOT EXISTS oauth_account ON oauth_artifacts(account_id);
CREATE TABLE IF NOT EXISTS identity_audit(id TEXT PRIMARY KEY,json TEXT NOT NULL,created_at TEXT,natural_key TEXT UNIQUE,version INTEGER); CREATE INDEX IF NOT EXISTS identity_audit_page ON identity_audit(created_at,id);
CREATE TABLE IF NOT EXISTS identity_administrator_assignments(id TEXT PRIMARY KEY,json TEXT NOT NULL,created_at TEXT,natural_key TEXT UNIQUE,version INTEGER);
CREATE INDEX IF NOT EXISTS identity_administrators_page ON identity_administrator_assignments(created_at,id);
CREATE TABLE IF NOT EXISTS setup_credentials(id TEXT PRIMARY KEY,json TEXT NOT NULL,created_at TEXT NOT NULL,version INTEGER NOT NULL,user_id TEXT NOT NULL,purpose TEXT NOT NULL,expires_at TEXT NOT NULL,consumed_at TEXT,revoked_at TEXT);
CREATE INDEX IF NOT EXISTS setup_credentials_user ON setup_credentials(user_id,created_at,id);
CREATE INDEX IF NOT EXISTS setup_credentials_expiry ON setup_credentials(expires_at);
PRAGMA user_version=2;`);
    try {
      upsertArtifact(db, resourceAccessMigrationMarker());
      db.exec("COMMIT");
    } catch (error) {
      db.exec("ROLLBACK");
      throw error;
    }
  }
  if (version === 1)
    db.exec(`BEGIN IMMEDIATE;
ALTER TABLE oauth_artifacts ADD COLUMN account_id TEXT;
CREATE INDEX IF NOT EXISTS oauth_account ON oauth_artifacts(account_id);
CREATE TABLE IF NOT EXISTS identity_administrator_assignments(id TEXT PRIMARY KEY,json TEXT NOT NULL,created_at TEXT,natural_key TEXT UNIQUE,version INTEGER);
CREATE INDEX IF NOT EXISTS identity_administrators_page ON identity_administrator_assignments(created_at,id);
CREATE TABLE IF NOT EXISTS setup_credentials(id TEXT PRIMARY KEY,json TEXT NOT NULL,created_at TEXT NOT NULL,version INTEGER NOT NULL,user_id TEXT NOT NULL,purpose TEXT NOT NULL,expires_at TEXT NOT NULL,consumed_at TEXT,revoked_at TEXT);
CREATE INDEX IF NOT EXISTS setup_credentials_user ON setup_credentials(user_id,created_at,id);
CREATE INDEX IF NOT EXISTS setup_credentials_expiry ON setup_credentials(expires_at);
PRAGMA user_version=2; COMMIT;`);
}
function insert<T extends object>(
  db: DatabaseSync,
  table: string,
  id: string,
  v: T,
  created?: string,
  version?: number,
  natural?: string,
): T {
  try {
    db.prepare(
      `INSERT INTO ${table}(id,json,created_at,natural_key,version) VALUES(?,?,?,?,?)`,
    ).run(
      id,
      JSON.stringify(v),
      created ?? null,
      natural ?? null,
      version ?? null,
    );
    return v;
  } catch (e) {
    throw translate(e);
  }
}
function insertSession(db: DatabaseSync, v: BrowserSession) {
  try {
    db.prepare(
      "INSERT INTO browser_sessions(id,json,created_at,version,user_id,expires_at,revoked_at) VALUES(?,?,?,?,?,?,?)",
    ).run(
      v.idHash,
      JSON.stringify(v),
      v.createdAt,
      v.version,
      v.userId,
      v.expiresAt,
      v.revokedAt ?? null,
    );
    return v;
  } catch (e) {
    throw translate(e);
  }
}
function insertSetupCredential(
  db: DatabaseSync,
  value: SetupRecoveryCredential,
): SetupRecoveryCredential {
  try {
    db.prepare(
      "INSERT INTO setup_credentials(id,json,created_at,version,user_id,purpose,expires_at,consumed_at,revoked_at) VALUES(?,?,?,?,?,?,?,?,?)",
    ).run(
      value.idHash,
      JSON.stringify(value),
      value.createdAt,
      value.version,
      value.userId,
      value.purpose,
      value.expiresAt,
      value.consumedAt ?? null,
      value.revokedAt ?? null,
    );
    return value;
  } catch (error) {
    throw translate(error);
  }
}
function consumeSetupCredential(
  db: DatabaseSync,
  id: string,
  consumedAt: string,
): SetupRecoveryCredential | null {
  const current = find<SetupRecoveryCredential>(db, "setup_credentials", id);
  if (
    current === null ||
    current.consumedAt !== undefined ||
    current.revokedAt !== undefined ||
    current.expiresAt <= consumedAt
  )
    return null;
  const consumed = {
    ...current,
    consumedAt,
    version: current.version + 1,
  };
  const result = db
    .prepare(
      "UPDATE setup_credentials SET json=?,version=?,consumed_at=? WHERE id=? AND version=? AND consumed_at IS NULL AND revoked_at IS NULL AND expires_at>?",
    )
    .run(
      JSON.stringify(consumed),
      consumed.version,
      consumedAt,
      id,
      current.version,
      consumedAt,
    );
  return Number(result.changes) === 1 ? consumed : null;
}
function revokeSetupCredentials(
  db: DatabaseSync,
  userId: string,
  revokedAt: string,
): number {
  const rows = db
    .prepare(
      "SELECT json FROM setup_credentials WHERE user_id=? AND consumed_at IS NULL AND revoked_at IS NULL",
    )
    .all(userId) as { readonly json: string }[];
  let count = 0;
  for (const row of rows) {
    const current = parse<SetupRecoveryCredential>(row.json);
    const revoked = {
      ...current,
      revokedAt,
      version: current.version + 1,
    };
    const result = db
      .prepare(
        "UPDATE setup_credentials SET json=?,version=?,revoked_at=? WHERE id=? AND version=? AND consumed_at IS NULL AND revoked_at IS NULL",
      )
      .run(
        JSON.stringify(revoked),
        revoked.version,
        revokedAt,
        current.idHash,
        current.version,
      );
    count += Number(result.changes);
  }
  return count;
}
function listSetupCredentials(
  db: DatabaseSync,
  userId: string,
  page: PageRequest,
): Page<SetupRecoveryCredential> {
  if (page.limit < 1 || page.limit > 200) throw new RangeError("limit");
  const after =
    page.after === undefined
      ? undefined
      : parse<{ at: string; id: string }>(
          Buffer.from(page.after, "base64url").toString(),
        );
  const rows = db
    .prepare(
      "SELECT id,created_at,json FROM setup_credentials WHERE user_id=? AND (? IS NULL OR created_at>? OR(created_at=? AND id>?)) ORDER BY created_at,id LIMIT ?",
    )
    .all(
      userId,
      after?.at ?? null,
      after?.at ?? null,
      after?.at ?? null,
      after?.id ?? null,
      page.limit + 1,
    ) as { id: string; created_at: string; json: string }[];
  const visible = rows.slice(0, page.limit);
  const last = visible.at(-1);
  return {
    items: visible.map((row) => parse<SetupRecoveryCredential>(row.json)),
    ...(rows.length > page.limit && last
      ? {
          nextCursor: Buffer.from(
            JSON.stringify({ at: last.created_at, id: last.id }),
          ).toString("base64url"),
        }
      : {}),
  };
}
function find<T>(db: DatabaseSync, t: string, id: string): T | null {
  const r = db.prepare(`SELECT json FROM ${t} WHERE id=?`).get(id);
  return r === undefined ? null : parse<T>(String(r.json));
}
function findNatural<T>(db: DatabaseSync, t: string, key: string): T | null {
  const r = db.prepare(`SELECT json FROM ${t} WHERE natural_key=?`).get(key);
  return r === undefined ? null : parse<T>(String(r.json));
}
function cas<T extends object>(
  db: DatabaseSync,
  t: string,
  id: string,
  v: T & { readonly version: number },
  expected: number,
  natural?: string,
): T {
  if (v.version !== expected + 1) throw new IdentityConflictError();
  const result = db
    .prepare(
      `UPDATE ${t} SET json=?,version=?,natural_key=COALESCE(?,natural_key) WHERE id=? AND version=?`,
    )
    .run(JSON.stringify(v), v.version, natural ?? null, id, expected);
  if (Number(result.changes) === 1) return v;
  if (find(db, t, id) === null) throw new IdentityNotFoundError();
  throw new IdentityConflictError();
}
function upsertArtifact(db: DatabaseSync, v: OAuthArtifact, replace = true): OAuthArtifact {
  const current = replace ? findArtifact(db, v.model, v.id) : null;
  const stored =
    current === null
      ? v
      : { ...v, createdAt: current.createdAt, version: current.version + 1 };
  try {
    db.prepare(
      `INSERT INTO oauth_artifacts(model,id,json,expires_at,consumed_at,grant_id,user_code,uid,account_id,created_at,updated_at,version) VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ${replace ? "ON CONFLICT(model,id) DO UPDATE SET json=excluded.json,expires_at=excluded.expires_at,consumed_at=excluded.consumed_at,grant_id=excluded.grant_id,user_code=excluded.user_code,uid=excluded.uid,account_id=excluded.account_id,updated_at=excluded.updated_at,version=excluded.version" : ""}`,
    ).run(
      stored.model,
      stored.id,
      JSON.stringify(stored),
      stored.expiresAt ?? null,
      stored.consumedAt ?? null,
      stored.grantId ?? null,
      stored.userCode ?? null,
      stored.uid ?? null,
      stored.accountId ?? null,
      stored.createdAt,
      stored.updatedAt,
      stored.version,
    );
    return stored;
  } catch (e) {
    throw translate(e);
  }
}
function findArtifact(db: DatabaseSync, m: string, id: string) {
  return findArtifactIndex(db, "model=? AND id=?", m, id);
}
function findArtifactIndex(
  db: DatabaseSync,
  where: string,
  ...args: string[]
): OAuthArtifact | null {
  const r = db
    .prepare(`SELECT json FROM oauth_artifacts WHERE ${where}`)
    .get(...args);
  return r === undefined ? null : parse<OAuthArtifact>(String(r.json));
}
function list<T>(
  db: DatabaseSync,
  t: string,
  p: PageRequest,
  newestFirst = false,
): Page<T> {
  if (p.limit < 1 || p.limit > 200) throw new RangeError("limit");
  const a =
    p.after === undefined
      ? undefined
      : parse<{ at: string; id: string }>(
          Buffer.from(p.after, "base64url").toString(),
        );
  const direction = newestFirst ? "DESC" : "ASC";
  const comparison = newestFirst ? "<" : ">";
  const seek = a ? `AND (created_at,id) ${comparison} (?,?)` : "";
  const rows = db
    .prepare(
      `SELECT id,created_at,json FROM ${t} WHERE created_at IS NOT NULL ${seek}
       ORDER BY created_at ${direction},id ${direction} LIMIT ?`,
    )
    .all(...(a ? [a.at, a.id, p.limit + 1] : [p.limit + 1])) as {
      id: string;
      created_at: string;
      json: string;
    }[];
  const visible = rows.slice(0, p.limit);
  const items = visible.map((r) => parse<T>(r.json));
  const last = visible.at(-1);
  return {
    items,
    ...(rows.length > p.limit && last
      ? {
          nextCursor: Buffer.from(
            JSON.stringify({ at: last.created_at, id: last.id }),
          ).toString("base64url"),
        }
      : {}),
  };
}

function listArtifacts(
  db: DatabaseSync,
  model: string,
  page: PageRequest,
  accountId?: UserId,
): Page<OAuthArtifact> {
  if (
    !Number.isSafeInteger(page.limit) ||
    page.limit < 1 ||
    page.limit > 200
  )
    throw new RangeError("limit");
  const after =
    page.after === undefined
      ? undefined
      : (JSON.parse(
          Buffer.from(page.after, "base64url").toString(),
        ) as { at: string; id: string });
  const rows = db
    .prepare(
      `SELECT id,created_at,json FROM oauth_artifacts WHERE model=? ${accountId === undefined ? "" : "AND account_id=?"} AND (? IS NULL OR created_at>? OR (created_at=? AND id>?)) ORDER BY created_at,id LIMIT ?`,
    )
    .all(
      model,
      ...(accountId === undefined ? [] : [accountId]),
      after?.at ?? null,
      after?.at ?? null,
      after?.at ?? null,
      after?.id ?? null,
      page.limit + 1,
    ) as { id: string; created_at: string; json: string }[];
  const visible = rows.slice(0, page.limit);
  const items = visible.map((row) => parse<OAuthArtifact>(row.json));
  const last = visible.at(-1);
  return {
    items,
    ...(rows.length > page.limit && last !== undefined
      ? {
          nextCursor: Buffer.from(
            JSON.stringify({ at: last.created_at, id: last.id }),
          ).toString("base64url"),
        }
      : {}),
  };
}
function parse<T>(v: string): T {
  return JSON.parse(v) as T;
}
function translate(e: unknown): Error {
  if (e instanceof IdentityStorageError) return e;
  const message = e instanceof Error ? e.message : String(e);
  if (/UNIQUE|PRIMARY KEY/i.test(message))
    return new IdentityAlreadyExistsError(undefined, { cause: e });
  return e instanceof Error ? e : new Error(message);
}
