import {
  IdentityAlreadyExistsError,
  IdentityConflictError,
  IdentityNotFoundError,
} from "../errors.js";
import type {
  IdentityDatabaseAdapter,
  IdentityRepositories,
} from "../storage.js";
import type {
  AuditPageRequest,
  BrowserSession,
  IdentityAdministratorAssignment,
  IdentityAuditEvent,
  IdentityStorageHealth,
  IdentityUser,
  OAuthArtifact,
  Page,
  PageRequest,
  PasswordCredential,
  SetupRecoveryCredential,
} from "../types.js";

interface State {
  users: Map<string, IdentityUser>;
  administratorAssignments: Map<string, IdentityAdministratorAssignment>;
  credentials: Map<string, PasswordCredential>;
  setupCredentials: Map<string, SetupRecoveryCredential>;
  sessions: Map<string, BrowserSession>;
  artifacts: Map<string, OAuthArtifact>;
  audit: Map<string, IdentityAuditEvent>;
}

const fresh = (): State => ({
  users: new Map(),
  administratorAssignments: new Map(),
  credentials: new Map(),
  setupCredentials: new Map(),
  sessions: new Map(),
  artifacts: new Map(),
  audit: new Map(),
});
const clone = <T>(value: T): T => structuredClone(value);
const artifactKey = (model: string, id: string): string =>
  `${model}\u0000${id}`;

class Mutex {
  #tail = Promise.resolve();
  async run<T>(work: () => Promise<T>): Promise<T> {
    const previous = this.#tail;
    let release!: () => void;
    this.#tail = new Promise<void>((resolve) => {
      release = resolve;
    });
    await previous;
    try {
      return await work();
    } finally {
      release();
    }
  }
}

export class InMemoryIdentityDatabaseAdapter
  implements IdentityDatabaseAdapter
{
  #state = fresh();
  #open = false;
  readonly #mutex = new Mutex();

  public get reads(): IdentityRepositories {
    this.#assertOpen();
    return repositories(this.#state);
  }

  public async initialize(): Promise<void> {
    this.#open = true;
  }
  public async close(): Promise<void> {
    this.#open = false;
  }
  public async health(): Promise<IdentityStorageHealth> {
    return {
      status: this.#open ? "healthy" : "unhealthy",
      checkedAt: new Date().toISOString(),
    };
  }
  public async transaction<T>(
    work: (repositories: IdentityRepositories) => Promise<T>,
  ): Promise<T> {
    this.#assertOpen();
    return this.#mutex.run(async () => {
      const state = clone(this.#state);
      const result = await work(repositories(state));
      this.#state = state;
      return clone(result);
    });
  }
  #assertOpen(): void {
    if (!this.#open) throw new Error("Identity database is closed");
  }
}

function repositories(state: State): IdentityRepositories {
  return {
    users: {
      async insert(value) {
        if (
          state.users.has(value.id) ||
          [...state.users.values()].some(
            (item) => item.normalizedLogin === value.normalizedLogin,
          )
        ) {
          throw new IdentityAlreadyExistsError();
        }
        state.users.set(value.id, clone(value));
        return clone(value);
      },
      async findById(id) {
        return clone(state.users.get(id) ?? null);
      },
      async findByNormalizedLogin(login) {
        return clone(
          [...state.users.values()].find(
            (item) => item.normalizedLogin === login,
          ) ?? null,
        );
      },
      async compareAndSet(value, expected) {
        const current = state.users.get(value.id);
        if (current === undefined) throw new IdentityNotFoundError();
        if (current.version !== expected || value.version !== expected + 1)
          throw new IdentityConflictError();
        if (
          [...state.users.values()].some(
            (item) =>
              item.id !== value.id &&
              item.normalizedLogin === value.normalizedLogin,
          )
        )
          throw new IdentityAlreadyExistsError();
        state.users.set(value.id, clone(value));
        return clone(value);
      },
      async list(page) {
        return paginate(
          [...state.users.values()],
          page,
          (item) => item.createdAt,
          (item) => item.id,
        );
      },
    },
    administratorAssignments: {
      async insert(value) {
        if (
          state.administratorAssignments.has(value.userId) ||
          (value.assignedBy === undefined &&
            [...state.administratorAssignments.values()].some(
              (item) => item.assignedBy === undefined,
            ))
        )
          throw new IdentityAlreadyExistsError();
        state.administratorAssignments.set(value.userId, clone(value));
        return clone(value);
      },
      async findByUserId(userId) {
        return clone(state.administratorAssignments.get(userId) ?? null);
      },
      async compareAndSet(value, expected) {
        const current = state.administratorAssignments.get(value.userId);
        if (current === undefined) throw new IdentityNotFoundError();
        if (current.version !== expected || value.version !== expected + 1)
          throw new IdentityConflictError();
        state.administratorAssignments.set(value.userId, clone(value));
        return clone(value);
      },
      async list(page) {
        return paginate(
          [...state.administratorAssignments.values()],
          page,
          (item) => item.assignedAt,
          (item) => item.userId,
        );
      },
    },
    passwordCredentials: {
      async findByUserId(id) {
        return clone(state.credentials.get(id) ?? null);
      },
      async insert(value) {
        if (state.credentials.has(value.userId))
          throw new IdentityAlreadyExistsError();
        state.credentials.set(value.userId, clone(value));
        return clone(value);
      },
      async compareAndSet(value, expected) {
        const current = state.credentials.get(value.userId);
        if (current === undefined) throw new IdentityNotFoundError();
        if (current.version !== expected || value.version !== expected + 1)
          throw new IdentityConflictError();
        state.credentials.set(value.userId, clone(value));
        return clone(value);
      },
    },
    setupCredentials: {
      async insert(value) {
        if (state.setupCredentials.has(value.idHash))
          throw new IdentityAlreadyExistsError();
        state.setupCredentials.set(value.idHash, clone(value));
        return clone(value);
      },
      async findByHash(idHash) {
        return clone(state.setupCredentials.get(idHash) ?? null);
      },
      async consume(idHash, consumedAt) {
        const current = state.setupCredentials.get(idHash);
        if (
          current === undefined ||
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
        state.setupCredentials.set(idHash, consumed);
        return clone(consumed);
      },
      async revokeAllForUser(userId, revokedAt) {
        let count = 0;
        for (const credential of state.setupCredentials.values())
          if (
            credential.userId === userId &&
            credential.consumedAt === undefined &&
            credential.revokedAt === undefined
          ) {
            state.setupCredentials.set(credential.idHash, {
              ...credential,
              revokedAt,
              version: credential.version + 1,
            });
            count += 1;
          }
        return count;
      },
      async listByUser(userId, page) {
        return paginate(
          [...state.setupCredentials.values()].filter(
            (item) => item.userId === userId,
          ),
          page,
          (item) => item.createdAt,
          (item) => item.idHash,
        );
      },
    },
    browserSessions: {
      async insert(value) {
        if (state.sessions.has(value.idHash))
          throw new IdentityAlreadyExistsError();
        state.sessions.set(value.idHash, clone(value));
        return clone(value);
      },
      async findByHash(id) {
        return clone(state.sessions.get(id) ?? null);
      },
      async compareAndSet(value, expected) {
        const current = state.sessions.get(value.idHash);
        if (current === undefined) throw new IdentityNotFoundError();
        if (current.version !== expected || value.version !== expected + 1)
          throw new IdentityConflictError();
        state.sessions.set(value.idHash, clone(value));
        return clone(value);
      },
      async revokeAllForUser(userId, revokedAt) {
        let count = 0;
        for (const session of state.sessions.values())
          if (session.userId === userId && session.revokedAt === undefined) {
            state.sessions.set(session.idHash, {
              ...session,
              revokedAt,
              version: session.version + 1,
            });
            count += 1;
          }
        return count;
      },
    },
    oauthArtifacts: {
      async insert(value) {
        const key = artifactKey(value.model, value.id);
        if (state.artifacts.has(key)) throw new IdentityAlreadyExistsError();
        state.artifacts.set(key, clone(value));
        return clone(value);
      },
      async listByModel(model, page) {
        return paginate(
          [...state.artifacts.values()].filter((item) => item.model === model),
          page,
          (item) => item.createdAt,
          (item) => item.id,
        );
      },
      async upsert(value) {
        const key = artifactKey(value.model, value.id);
        const current = state.artifacts.get(key);
        const stored =
          current === undefined
            ? value
            : {
                ...value,
                createdAt: current.createdAt,
                version: current.version + 1,
              };
        state.artifacts.set(key, clone(stored));
        return clone(stored);
      },
      async find(model, id) {
        return clone(state.artifacts.get(artifactKey(model, id)) ?? null);
      },
      async listByAccount(accountId, model, page) {
        return paginate(
          [...state.artifacts.values()].filter(
            (item) => item.accountId === accountId && item.model === model,
          ),
          page,
          (item) => item.createdAt,
          (item) => item.id,
        );
      },
      async findByUserCode(model, code) {
        return clone(
          [...state.artifacts.values()].find(
            (item) => item.model === model && item.userCode === code,
          ) ?? null,
        );
      },
      async findByUid(model, uid) {
        return clone(
          [...state.artifacts.values()].find(
            (item) => item.model === model && item.uid === uid,
          ) ?? null,
        );
      },
      async consume(model, id, consumedAt) {
        const key = artifactKey(model, id);
        const current = state.artifacts.get(key);
        if (current === undefined || current.consumedAt !== undefined) return null;
        const value = {
          ...current,
          consumedAt,
          updatedAt: consumedAt,
          version: current.version + 1,
        };
        state.artifacts.set(key, value);
        return clone(value);
      },
      async destroy(model, id) {
        return state.artifacts.delete(artifactKey(model, id));
      },
      async revokeByGrantId(grantId) {
        let count = 0;
        for (const [key, value] of state.artifacts)
          if (value.grantId === grantId) {
            state.artifacts.delete(key);
            count += 1;
          }
        return count;
      },
      async revokeForAccount(accountId) {
        let count = 0;
        for (const [key, value] of state.artifacts)
          if (value.accountId === accountId) {
            state.artifacts.delete(key);
            count += 1;
          }
        return count;
      },
      async deleteExpired(before) {
        let count = 0;
        for (const [key, value] of state.artifacts)
          if (value.expiresAt !== undefined && value.expiresAt < before) {
            state.artifacts.delete(key);
            count += 1;
          }
        return count;
      },
    },
    audit: {
      async append(value) {
        if (state.audit.has(value.id)) throw new IdentityAlreadyExistsError();
        state.audit.set(value.id, clone(value));
        return clone(value);
      },
      async list(page) {
        return paginate(
          [...state.audit.values()],
          page,
          (item) => item.occurredAt,
          (item) => item.id,
          page.order ?? "asc",
        );
      },
    },
  };
}

function paginate<T>(
  values: readonly T[],
  page: PageRequest,
  at: (value: T) => string,
  id: (value: T) => string,
  order?: AuditPageRequest["order"],
): Page<T> {
  if (!Number.isSafeInteger(page.limit) || page.limit < 1 || page.limit > 200)
    throw new RangeError("Page limit must be 1-200");
  const after =
    page.after === undefined
      ? undefined
      : (JSON.parse(Buffer.from(page.after, "base64url").toString("utf8")) as {
          at: string;
          id: string;
        });
  const direction = order === "desc" ? -1 : 1;
  const compare = (a: string, b: string) => (a === b ? 0 : a < b ? -1 : 1);
  const compareForSort = order === undefined
    ? (a: string, b: string) => a.localeCompare(b)
    : compare;
  const sorted = values
    .filter((value) =>
      after === undefined ||
      direction * (compare(at(value), after.at) || compare(id(value), after.id)) > 0,
    )
    .sort((a, b) =>
      direction * (compareForSort(at(a), at(b)) || compareForSort(id(a), id(b))),
    );
  const items = sorted.slice(0, page.limit).map(clone);
  const last = items.at(-1);
  return {
    items,
    ...(sorted.length > page.limit && last !== undefined
      ? {
          nextCursor: Buffer.from(
            JSON.stringify({ at: at(last), id: id(last) }),
          ).toString("base64url"),
        }
      : {}),
  };
}
