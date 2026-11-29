import { randomBytes, randomUUID } from "node:crypto";
import {
  IdentityAlreadyExistsError,
  IdentityConflictError,
  identityId,
  type BrowserSession,
  type IdentityAuditEvent,
  type IdentityDatabaseAdapter,
  type IdentityUser,
  type JsonObject,
  type UserId,
} from "@nightmoss-identity/identity-core";
import { tokenHash } from "./token-hash.js";
import { IdentityServiceError } from "./errors.js";
import {
  consumePasswordVerificationTime,
  DEFAULT_PASSWORD_HASHING_OPTIONS,
  hashPassword,
  validatePassword,
  validatePasswordHashingOptions,
  verifyPassword,
  type PasswordHashingOptions,
} from "./password.js";

export interface IdentityServiceOptions {
  readonly passwordHashing?: Partial<PasswordHashingOptions>;
  readonly session?: Partial<{
    readonly ttlMs: number;
    readonly touchIntervalMs: number;
    readonly tokenBytes: number;
  }>;
  readonly now?: () => Date;
  readonly randomBytes?: (size: number) => Buffer;
  readonly randomId?: () => string;
}
export interface IdentityPrincipal {
  readonly subject: string;
  readonly login: string;
  readonly displayName: string;
  readonly kind: "human" | "service";
  /** Increases whenever credentials are reset or the account is disabled. */
  readonly authenticationVersion: number;
}
export interface AuthenticatedIdentitySession {
  readonly token: string;
  readonly expiresAt: string;
  readonly principal: IdentityPrincipal;
}

export class IdentityService {
  readonly #database: IdentityDatabaseAdapter;
  readonly #password: PasswordHashingOptions;
  readonly #session: {
    ttlMs: number;
    touchIntervalMs: number;
    tokenBytes: number;
  };
  readonly #now: () => Date;
  readonly #random: (size: number) => Buffer;
  readonly #id: () => string;
  public constructor(
    database: IdentityDatabaseAdapter,
    options: IdentityServiceOptions = {},
  ) {
    this.#database = database;
    this.#password = {
      ...DEFAULT_PASSWORD_HASHING_OPTIONS,
      ...options.passwordHashing,
    };
    validatePasswordHashingOptions(this.#password);
    this.#session = {
      ttlMs: 8 * 60 * 60_000,
      touchIntervalMs: 5 * 60_000,
      tokenBytes: 32,
      ...options.session,
    };
    if (
      this.#session.ttlMs < 300_000 ||
      this.#session.touchIntervalMs < 60_000 ||
      this.#session.touchIntervalMs > this.#session.ttlMs ||
      this.#session.tokenBytes < 32 ||
      this.#session.tokenBytes > 64
    )
      throw new TypeError("Invalid session options");
    this.#now = options.now ?? (() => new Date());
    this.#random = options.randomBytes ?? randomBytes;
    this.#id = options.randomId ?? randomUUID;
  }
  public async bootstrapAdministrator(input: {
    readonly login: string;
    readonly displayName: string;
    readonly password: string;
  }): Promise<IdentityPrincipal> {
    const login = normalizeLogin(input.login);
    const displayName = normalizeDisplayName(input.displayName);
    validatePassword(input.password, login);
    const now = this.#instant();
    const user: IdentityUser = {
      id: identityId(`usr_${this.#id().replaceAll("-", "_")}`),
      normalizedLogin: login,
      displayName,
      status: "active",
      kind: "human",
      authenticationVersion: 1,
      createdAt: now,
      updatedAt: now,
      version: 0,
    };
    const credential = await hashPassword(
      user.id,
      input.password,
      now,
      this.#password,
      this.#random,
    );
    try {
      await this.#database.transaction(async (repositories) => {
        const users = await repositories.users.list({ limit: 1 });
        const assignments = await repositories.administratorAssignments.list({ limit: 1 });
        if (users.items.length !== 0 || assignments.items.length !== 0)
          throw bootstrapUnavailable();
        await repositories.users.insert(user);
        await repositories.passwordCredentials.insert(credential);
        await repositories.administratorAssignments.insert({
          scope: "global",
          role: "identity-administrator",
          userId: user.id,
          status: "active",
          assignedAt: now,
          version: 0,
        });
        await repositories.audit.append(
          this.#audit("identity.user.created", user.id, now, undefined, {
            kind: user.kind,
            bootstrap: true,
          }),
        );
        await repositories.audit.append(
          this.#audit(
            "identity.administrator.assigned",
            user.id,
            now,
            undefined,
            { bootstrap: true },
          ),
        );
      });
    } catch (error) {
      if (
        error instanceof IdentityAlreadyExistsError ||
        (error instanceof IdentityServiceError &&
          error.code === "bootstrap_unavailable")
      )
        throw bootstrapUnavailable(error);
      throw error;
    }
    return principal(user);
  }
  public async authenticatePassword(input: {
    readonly login: string;
    readonly password: string;
  }): Promise<IdentityPrincipal> {
    return principal(await this.#verifyCredentials(input));
  }
  public async findAccountById(id: string): Promise<IdentityPrincipal | null> {
    let userId: UserId;
    try {
      userId = identityId<"user">(id);
    } catch {
      return null;
    }
    const user = await this.#database.reads.users.findById(userId);
    return user === null || user.status !== "active" ? null : principal(user);
  }
  public async login(input: {
    readonly login: string;
    readonly password: string;
  }): Promise<AuthenticatedIdentitySession> {
    const user = await this.#verifyCredentials(input);
    const token = this.#random(this.#session.tokenBytes).toString("base64url");
    const now = this.#instant();
    const expiresAt = new Date(
      Date.parse(now) + this.#session.ttlMs,
    ).toISOString();
    const session: BrowserSession = {
      idHash: sessionHash(token),
      userId: user.id,
      authenticationVersion: user.authenticationVersion,
      createdAt: now,
      lastSeenAt: now,
      expiresAt,
      version: 0,
    };
    await this.#database.transaction(async (r) => {
      await r.browserSessions.insert(session);
      await r.audit.append(
        this.#audit("identity.session.created", user.id, now, user.id, {}),
      );
    });
    return { token, expiresAt, principal: principal(user) };
  }
  public async authenticate(token: string): Promise<IdentityPrincipal> {
    return principal((await this.#validSession(token, true)).user);
  }
  public async logout(token: string): Promise<void> {
    const hash = safeSessionHash(token);
    if (hash === null) return;
    const session = await this.#database.reads.browserSessions.findByHash(hash);
    if (session === null || session.revokedAt !== undefined) return;
    const now = this.#instant();
    await this.#database.transaction(async (r) => {
      await r.browserSessions.compareAndSet(
        { ...session, revokedAt: now, version: session.version + 1 },
        session.version,
      );
      await r.audit.append(
        this.#audit(
          "identity.session.revoked",
          session.userId,
          now,
          session.userId,
          {},
        ),
      );
    });
  }
  async #validSession(
    token: string,
    touch: boolean,
  ): Promise<{ session: BrowserSession; user: IdentityUser }> {
    const hash = safeSessionHash(token);
    if (hash === null) throw invalidSession();
    const session = await this.#database.reads.browserSessions.findByHash(hash);
    if (session === null) throw invalidSession();
    const user = await this.#database.reads.users.findById(session.userId);
    const now = this.#instant();
    if (
      user === null ||
      user.status !== "active" ||
      session.revokedAt !== undefined ||
      session.expiresAt <= now ||
      session.authenticationVersion !== user.authenticationVersion
    )
      throw invalidSession();
    if (
      touch &&
      Date.parse(now) - Date.parse(session.lastSeenAt) >=
        this.#session.touchIntervalMs
    )
      try {
        await this.#database.transaction((r) =>
          r.browserSessions.compareAndSet(
            { ...session, lastSeenAt: now, version: session.version + 1 },
            session.version,
          ),
        );
      } catch (error) {
        if (!(error instanceof IdentityConflictError)) throw error;
      }
    return { session, user };
  }
  async #verifyCredentials(input: {
    readonly login: string;
    readonly password: string;
  }): Promise<IdentityUser> {
    let login: string;
    try {
      login = normalizeLogin(input.login);
    } catch {
      await consumePasswordVerificationTime(input.password, this.#password);
      throw invalidCredentials();
    }
    const user = await this.#database.reads.users.findByNormalizedLogin(login);
    const credential =
      user === null
        ? null
        : await this.#database.reads.passwordCredentials.findByUserId(user.id);
    const valid =
      credential === null
        ? (await consumePasswordVerificationTime(
            input.password,
            this.#password,
          ),
          false)
        : await verifyPassword(input.password, credential);
    if (
      !valid ||
      user === null ||
      user.status !== "active" ||
      user.kind !== "human"
    )
      throw invalidCredentials();
    return user;
  }
  #instant(): string {
    const value = this.#now();
    if (Number.isNaN(value.getTime())) throw new TypeError("Invalid clock");
    return value.toISOString();
  }
  #audit(
    type: string,
    subjectId: string,
    occurredAt: string,
    actorId: UserId | undefined,
    data: JsonObject,
  ): IdentityAuditEvent {
    return {
      id: identityId<"audit-event">(`aud_${this.#id().replaceAll("-", "_")}`),
      type,
      ...(actorId === undefined ? {} : { actorId }),
      subjectId,
      occurredAt,
      data,
    };
  }
}
export const createIdentityService = (
  database: IdentityDatabaseAdapter,
  options?: IdentityServiceOptions,
) => new IdentityService(database, options);
export function normalizeLogin(value: string): string {
  const result = value.normalize("NFKC").trim().toLowerCase();
  if (
    result.length < 3 ||
    Buffer.byteLength(result) > 254 ||
    /[\s\p{Cc}]/u.test(result)
  )
    throw new IdentityServiceError("invalid_input", "Invalid login");
  return result;
}
function normalizeDisplayName(value: string): string {
  const result = value.normalize("NFKC").trim();
  if (result.length < 1 || result.length > 100 || /\p{Cc}/u.test(result))
    throw new IdentityServiceError("invalid_input", "Invalid display name");
  return result;
}
function principal(value: IdentityUser): IdentityPrincipal {
  return {
    subject: value.id,
    login: value.normalizedLogin,
    displayName: value.displayName,
    kind: value.kind,
    authenticationVersion: value.authenticationVersion,
  };
}
function sessionHash(token: string) {
  return tokenHash<"session-hash">(token);
}
function safeSessionHash(token: string) {
  return token.length >= 40 &&
    token.length <= 128 &&
    /^[A-Za-z0-9_-]+$/u.test(token)
    ? sessionHash(token)
    : null;
}
function invalidCredentials() {
  return new IdentityServiceError(
    "invalid_credentials",
    "Login or password is incorrect",
  );
}
function invalidSession() {
  return new IdentityServiceError(
    "invalid_session",
    "Session is invalid or expired",
  );
}
function bootstrapUnavailable(cause?: unknown) {
  return new IdentityServiceError(
    "bootstrap_unavailable",
    "Identity has already been bootstrapped",
    cause === undefined ? undefined : { cause },
  );
}
