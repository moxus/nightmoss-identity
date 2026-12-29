import { randomBytes, randomUUID } from "node:crypto";
import {
  IdentityAlreadyExistsError,
  IdentityConflictError,
  identityId,
  isActiveIdentityAdministratorAssignment,
  type AuditPageRequest,
  type IdentityAuditEvent,
  type IdentityDatabaseAdapter,
  type IdentityRepositories,
  type IdentityUser,
  type JsonObject,
  type Page,
  type PageRequest,
  type PasswordCredential,
  type SetupCredentialHash,
  type SetupCredentialPurpose,
  type SetupRecoveryCredential,
  type UserId,
} from "@nightmoss-identity/identity-core";
import { tokenHash } from "./token-hash.js";
import {
  activeAdministratorAssignment,
  requireAdministrator,
} from "./administrator.js";
import { IdentityServiceError } from "./errors.js";
import { normalizeLogin } from "./identity-service.js";
import {
  consumePasswordVerificationTime,
  DEFAULT_PASSWORD_HASHING_OPTIONS,
  hashPassword,
  validatePassword,
  validatePasswordHashingOptions,
  verifyPassword,
  type PasswordHashingOptions,
} from "./password.js";

export interface IdentityUserView {
  readonly id: UserId;
  readonly login: string;
  readonly displayName: string;
  readonly status: IdentityUser["status"];
  readonly kind: IdentityUser["kind"];
  readonly createdAt: string;
  readonly updatedAt: string;
  readonly version: number;
}

export interface IssuedIdentityCredential {
  /** Returned exactly once and never persisted or included in audit data. */
  readonly credential: string;
  readonly purpose: SetupCredentialPurpose;
  readonly expiresAt: string;
  readonly user: IdentityUserView;
}

export interface IdentityUserLifecycleServiceOptions {
  readonly passwordHashing?: Partial<PasswordHashingOptions>;
  readonly credentials?: Partial<{
    readonly setupTtlMs: number;
    readonly recoveryTtlMs: number;
    readonly tokenBytes: number;
  }>;
  readonly now?: () => Date;
  readonly randomBytes?: (size: number) => Buffer;
  readonly randomId?: () => string;
}

export class IdentityUserLifecycleService {
  readonly #database: IdentityDatabaseAdapter;
  readonly #password: PasswordHashingOptions;
  readonly #credentials: {
    readonly setupTtlMs: number;
    readonly recoveryTtlMs: number;
    readonly tokenBytes: number;
  };
  readonly #now: () => Date;
  readonly #random: (size: number) => Buffer;
  readonly #id: () => string;

  public constructor(
    database: IdentityDatabaseAdapter,
    options: IdentityUserLifecycleServiceOptions = {},
  ) {
    this.#database = database;
    this.#password = {
      ...DEFAULT_PASSWORD_HASHING_OPTIONS,
      ...options.passwordHashing,
    };
    validatePasswordHashingOptions(this.#password);
    this.#credentials = {
      setupTtlMs: 24 * 60 * 60_000,
      recoveryTtlMs: 60 * 60_000,
      tokenBytes: 32,
      ...options.credentials,
    };
    if (
      this.#credentials.setupTtlMs < 300_000 ||
      this.#credentials.recoveryTtlMs < 300_000 ||
      this.#credentials.setupTtlMs > 7 * 24 * 60 * 60_000 ||
      this.#credentials.recoveryTtlMs > 24 * 60 * 60_000 ||
      this.#credentials.tokenBytes < 32 ||
      this.#credentials.tokenBytes > 64
    )
      throw new TypeError("Invalid setup/recovery credential options");
    this.#now = options.now ?? (() => new Date());
    this.#random = options.randomBytes ?? randomBytes;
    this.#id = options.randomId ?? randomUUID;
  }

  public async isAdministrator(userId: UserId): Promise<boolean> {
    return (await this.administratorAssignmentVersion(userId)) !== null;
  }

  public async administratorAssignmentVersion(userId: UserId): Promise<number | null> {
    return (await activeAdministratorAssignment(this.#database.reads, userId))?.version ?? null;
  }

  public async createPendingUser(input: {
    readonly login: string;
    readonly displayName: string;
    readonly actorId: UserId;
  }): Promise<IssuedIdentityCredential> {
    const login = normalizeLogin(input.login);
    const displayName = normalizeDisplayName(input.displayName);
    const now = this.#instant();
    const user: IdentityUser = {
      id: identityId(`usr_${this.#id().replaceAll("-", "_")}`),
      normalizedLogin: login,
      displayName,
      status: "pending-setup",
      kind: "human",
      authenticationVersion: 1,
      createdAt: now,
      updatedAt: now,
      version: 0,
    };
    const issued = this.#credential(user, "setup", input.actorId, now);
    await this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, input.actorId);
      await repositories.users.insert(user);
      await repositories.setupCredentials.insert(issued.stored);
      await repositories.audit.append(
        this.#audit("identity.user.created", user.id, now, input.actorId, {
          kind: user.kind,
          status: user.status,
        }),
      );
      await repositories.audit.append(
        this.#audit(
          "identity.credential.issued",
          user.id,
          now,
          input.actorId,
          { purpose: "setup", expiresAt: issued.stored.expiresAt },
        ),
      );
    });
    return {
      credential: issued.raw,
      purpose: "setup",
      expiresAt: issued.stored.expiresAt,
      user: view(user),
    };
  }

  public async listUsers(
    actorId: UserId,
    page: PageRequest,
  ): Promise<Page<IdentityUserView>> {
    return this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, actorId);
      const result = await repositories.users.list(page);
      return { ...result, items: result.items.map(view) };
    });
  }

  public async listAuditEvents(
    actorId: UserId,
    page: AuditPageRequest,
  ): Promise<Page<IdentityAuditEvent>> {
    return this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, actorId);
      return repositories.audit.list(page);
    });
  }

  public async getUser(
    actorId: UserId,
    userId: UserId,
  ): Promise<IdentityUserView> {
    return this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, actorId);
      return view(await requireUser(repositories, userId));
    });
  }

  public async updateUser(input: {
    readonly actorId: UserId;
    readonly userId: UserId;
    readonly expectedVersion: number;
    readonly login?: string;
    readonly displayName?: string;
  }): Promise<IdentityUserView> {
    if (input.login === undefined && input.displayName === undefined)
      throw new IdentityServiceError(
        "invalid_input",
        "At least one user field is required",
      );
    const normalizedLogin =
      input.login === undefined ? undefined : normalizeLogin(input.login);
    const displayName =
      input.displayName === undefined
        ? undefined
        : normalizeDisplayName(input.displayName);
    const now = this.#instant();
    return this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, input.actorId);
      const current = await requireUser(repositories, input.userId);
      if (current.version !== input.expectedVersion) throw conflict();
      const updated: IdentityUser = {
        ...current,
        ...(normalizedLogin === undefined ? {} : { normalizedLogin }),
        ...(displayName === undefined ? {} : { displayName }),
        updatedAt: now,
        version: current.version + 1,
      };
      await repositories.users.compareAndSet(updated, current.version);
      await repositories.audit.append(
        this.#audit(
          "identity.user.updated",
          current.id,
          now,
          input.actorId,
          {
            loginChanged:
              normalizedLogin !== undefined &&
              normalizedLogin !== current.normalizedLogin,
            displayNameChanged:
              displayName !== undefined && displayName !== current.displayName,
          },
        ),
      );
      return view(updated);
    });
  }

  public async redeemCredential(input: {
    readonly credential: string;
    readonly password: string;
  }): Promise<IdentityUserView> {
    const idHash = safeCredentialHash(input.credential);
    const stored =
      idHash === null
        ? null
        : await this.#database.reads.setupCredentials.findByHash(idHash);
    const user =
      stored === null
        ? null
        : await this.#database.reads.users.findById(stored.userId);
    if (stored === null || user === null) {
      await consumePasswordVerificationTime(input.password, this.#password);
      throw invalidCredential();
    }
    validatePassword(input.password, user.normalizedLogin);
    const now = this.#instant();
    const hashed = await hashPassword(
      user.id,
      input.password,
      now,
      this.#password,
      this.#random,
    );
    return this.#transaction(async (repositories) => {
      const currentUser = await requireUser(repositories, user.id);
      const consumed = await repositories.setupCredentials.consume(
        stored.idHash,
        now,
      );
      if (consumed === null || consumed.purpose !== stored.purpose)
        throw invalidCredential();
      let credential: PasswordCredential;
      if (consumed.purpose === "setup") {
        if (currentUser.status !== "pending-setup") throw invalidCredential();
        credential = await repositories.passwordCredentials.insert(hashed);
      } else {
        if (currentUser.status === "pending-setup") throw invalidCredential();
        const prior =
          await repositories.passwordCredentials.findByUserId(currentUser.id);
        await repositories.oauthArtifacts.destroy("TotpCredential", currentUser.id);
        // A person disabled before completing setup has no password to replace.
        credential =
          prior === null
            ? await repositories.passwordCredentials.insert(hashed)
            : await repositories.passwordCredentials.compareAndSet(
                { ...hashed, version: prior.version + 1 },
                prior.version,
              );
      }
      const updated: IdentityUser = {
        ...currentUser,
        status:
          consumed.purpose === "setup" ? "active" : currentUser.status,
        authenticationVersion: currentUser.authenticationVersion + 1,
        updatedAt: now,
        version: currentUser.version + 1,
      };
      await repositories.users.compareAndSet(updated, currentUser.version);
      await repositories.browserSessions.revokeAllForUser(updated.id, now);
      await repositories.oauthArtifacts.revokeForAccount(updated.id);
      await repositories.audit.append(
        this.#audit(
          `identity.credential.${consumed.purpose}.redeemed`,
          updated.id,
          now,
          updated.id,
          { credentialVersion: credential.version },
        ),
      );
      return view(updated);
    });
  }

  /** Replaces the setup credential of a person who has not redeemed one yet. */
  public async reissueSetupCredential(input: {
    readonly actorId: UserId;
    readonly userId: UserId;
  }): Promise<IssuedIdentityCredential> {
    const now = this.#instant();
    return this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, input.actorId);
      const user = await requireUser(repositories, input.userId);
      if (user.status !== "pending-setup")
        throw new IdentityServiceError(
          "conflict",
          "Only accounts with pending setup can get a new setup credential",
        );
      const issued = this.#credential(user, "setup", input.actorId, now);
      // The new version makes a concurrent redemption of the old credential
      // conflict.
      const updated = { ...user, updatedAt: now, version: user.version + 1 };
      await repositories.users.compareAndSet(updated, user.version);
      await repositories.setupCredentials.revokeAllForUser(user.id, now);
      await repositories.setupCredentials.insert(issued.stored);
      await repositories.audit.append(
        this.#audit(
          "identity.credential.issued",
          user.id,
          now,
          input.actorId,
          { purpose: "setup", expiresAt: issued.stored.expiresAt },
        ),
      );
      return {
        credential: issued.raw,
        purpose: "setup",
        expiresAt: issued.stored.expiresAt,
        user: view(updated),
      };
    });
  }

  /**
   * Issues a recovery credential and ends the current password at once: it may
   * be the reason for the recovery. Until the credential is redeemed, only
   * another recovery gives access again, also after the credential expired.
   */
  public async startPasswordRecovery(input: {
    readonly actorId: UserId;
    readonly userId: UserId;
  }): Promise<IssuedIdentityCredential> {
    const now = this.#instant();
    // The hash of a random value nobody knows.
    const unusable = await hashPassword(
      input.userId,
      this.#random(32).toString("base64url"),
      now,
      this.#password,
      this.#random,
    );
    return this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, input.actorId);
      const user = await requireUser(repositories, input.userId);
      if (user.kind !== "human")
        throw new IdentityServiceError(
          "conflict",
          "Service accounts do not have password credentials",
        );
      if (user.status === "pending-setup")
        throw new IdentityServiceError(
          "conflict",
          "Pending users must complete initial setup",
        );
      const issued = this.#credential(user, "recovery", input.actorId, now);
      const prior = await repositories.passwordCredentials.findByUserId(user.id);
      if (prior !== null)
        await repositories.passwordCredentials.compareAndSet(
          { ...unusable, version: prior.version + 1 },
          prior.version,
        );
      await repositories.setupCredentials.revokeAllForUser(user.id, now);
      await repositories.browserSessions.revokeAllForUser(user.id, now);
      await repositories.oauthArtifacts.revokeForAccount(user.id);
      const updated = {
        ...user,
        authenticationVersion: user.authenticationVersion + 1,
        updatedAt: now,
        version: user.version + 1,
      };
      await repositories.users.compareAndSet(updated, user.version);
      await repositories.setupCredentials.insert(issued.stored);
      await repositories.audit.append(
        this.#audit(
          "identity.credential.recovery.issued",
          user.id,
          now,
          input.actorId,
          { expiresAt: issued.stored.expiresAt },
        ),
      );
      return {
        credential: issued.raw,
        purpose: "recovery",
        expiresAt: issued.stored.expiresAt,
        user: view(updated),
      };
    });
  }

  public async changePassword(input: {
    readonly userId: UserId;
    readonly currentPassword: string;
    readonly newPassword: string;
  }): Promise<void> {
    const [user, prior] = await Promise.all([
      this.#database.reads.users.findById(input.userId),
      this.#database.reads.passwordCredentials.findByUserId(input.userId),
    ]);
    const valid =
      prior === null
        ? (await consumePasswordVerificationTime(
            input.currentPassword,
            this.#password,
          ),
          false)
        : await verifyPassword(input.currentPassword, prior);
    if (
      !valid ||
      user?.status !== "active" ||
      user.kind !== "human" ||
      prior === null
    )
      throw invalidCredentials();
    validatePassword(input.newPassword, user.normalizedLogin);
    const now = this.#instant();
    const next = await hashPassword(
      user.id,
      input.newPassword,
      now,
      this.#password,
      this.#random,
    );
    await this.#transaction(async (repositories) => {
      const currentUser = await requireUser(repositories, user.id);
      const currentCredential =
        await repositories.passwordCredentials.findByUserId(user.id);
      if (
        currentUser.status !== "active" ||
        currentCredential === null ||
        currentCredential.version !== prior.version
      )
        throw conflict();
      await repositories.passwordCredentials.compareAndSet(
        { ...next, version: currentCredential.version + 1 },
        currentCredential.version,
      );
      await repositories.users.compareAndSet(
        {
          ...currentUser,
          authenticationVersion: currentUser.authenticationVersion + 1,
          updatedAt: now,
          version: currentUser.version + 1,
        },
        currentUser.version,
      );
      await repositories.setupCredentials.revokeAllForUser(user.id, now);
      await repositories.browserSessions.revokeAllForUser(user.id, now);
      await repositories.oauthArtifacts.revokeForAccount(user.id);
      await repositories.audit.append(
        this.#audit(
          "identity.password.changed",
          user.id,
          now,
          user.id,
          {},
        ),
      );
    });
  }

  public async disableUser(input: {
    readonly userId: UserId;
    readonly actorId: UserId;
  }): Promise<IdentityUserView> {
    const now = this.#instant();
    return this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, input.actorId);
      const user = await requireUser(repositories, input.userId);
      if (user.status === "disabled") return view(user);
      await this.#preventFinalAdministratorRemoval(repositories, user);
      const updated: IdentityUser = {
        ...user,
        status: "disabled",
        authenticationVersion: user.authenticationVersion + 1,
        updatedAt: now,
        version: user.version + 1,
      };
      await repositories.users.compareAndSet(updated, user.version);
      await repositories.setupCredentials.revokeAllForUser(user.id, now);
      await repositories.browserSessions.revokeAllForUser(user.id, now);
      // A service account's artifacts are its clients. Token issuance checks
      // the account status, so they can stay for when it is enabled again.
      if (user.kind === "human")
        await repositories.oauthArtifacts.revokeForAccount(user.id);
      await repositories.audit.append(
        this.#audit("identity.user.disabled", user.id, now, input.actorId, {}),
      );
      return view(updated);
    });
  }

  public async reenableUser(input: {
    readonly userId: UserId;
    readonly actorId: UserId;
  }): Promise<IdentityUserView> {
    const now = this.#instant();
    return this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, input.actorId);
      const user = await requireUser(repositories, input.userId);
      if (user.status !== "disabled")
        throw new IdentityServiceError("conflict", "User is not disabled");
      const updated: IdentityUser = {
        ...user,
        status: "active",
        authenticationVersion: user.authenticationVersion + 1,
        updatedAt: now,
        version: user.version + 1,
      };
      await repositories.users.compareAndSet(updated, user.version);
      await repositories.audit.append(
        this.#audit("identity.user.reenabled", user.id, now, input.actorId, {}),
      );
      return view(updated);
    });
  }

  public async assignAdministrator(input: {
    readonly userId: UserId;
    readonly actorId: UserId;
  }): Promise<void> {
    const now = this.#instant();
    await this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, input.actorId);
      const user = await requireUser(repositories, input.userId);
      if (user.status !== "active" || user.kind !== "human")
        throw new IdentityServiceError(
          "conflict",
          "Only active human users can administer Identity",
        );
      const current =
        await repositories.administratorAssignments.findByUserId(user.id);
      if (isActiveIdentityAdministratorAssignment(current))
        throw new IdentityServiceError(
          "conflict",
          "User is already an Identity administrator",
        );
      if (current === null) {
        await repositories.administratorAssignments.insert({
          scope: "global",
          role: "identity-administrator",
          userId: user.id,
          status: "active",
          assignedAt: now,
          assignedBy: input.actorId,
          version: 0,
        });
      } else {
        await repositories.administratorAssignments.compareAndSet(
          {
            scope: "global",
            role: "identity-administrator",
            userId: user.id,
            status: "active",
            assignedAt: now,
            assignedBy: input.actorId,
            version: current.version + 1,
          },
          current.version,
        );
      }
      await repositories.audit.append(
        this.#audit(
          "identity.administrator.assigned",
          user.id,
          now,
          input.actorId,
          {},
        ),
      );
    });
  }

  public async revokeAdministrator(input: {
    readonly userId: UserId;
    readonly actorId: UserId;
  }): Promise<void> {
    const now = this.#instant();
    await this.#transaction(async (repositories) => {
      await requireAdministrator(repositories, input.actorId);
      const assignment =
        await repositories.administratorAssignments.findByUserId(input.userId);
      if (!isActiveIdentityAdministratorAssignment(assignment))
        throw new IdentityServiceError(
          "conflict",
          "User is not an active Identity administrator",
        );
      if ((await this.#activeAdministratorCount(repositories)) <= 1)
        throw finalAdministrator();
      await repositories.administratorAssignments.compareAndSet(
        {
          ...assignment,
          status: "revoked",
          revokedAt: now,
          revokedBy: input.actorId,
          version: assignment.version + 1,
        },
        assignment.version,
      );
      await repositories.audit.append(
        this.#audit(
          "identity.administrator.revoked",
          input.userId,
          now,
          input.actorId,
          {},
        ),
      );
    });
  }

  async #preventFinalAdministratorRemoval(
    repositories: IdentityRepositories,
    user: IdentityUser,
  ): Promise<void> {
    const assignment =
      await repositories.administratorAssignments.findByUserId(user.id);
    if (
      user.status === "active" &&
      isActiveIdentityAdministratorAssignment(assignment) &&
      (await this.#activeAdministratorCount(repositories)) <= 1
    )
      throw finalAdministrator();
  }

  async #activeAdministratorCount(
    repositories: IdentityRepositories,
  ): Promise<number> {
    // A shared write makes concurrent administrator removals conflict even
    // when they touch disjoint people under MongoDB snapshot isolation.
    const now = this.#instant();
    await repositories.oauthArtifacts.upsert({
      model: "AdministratorRemovalGuard", id: "global", payload: {},
      createdAt: now, updatedAt: now, version: 0,
    });
    let count = 0;
    let after: string | undefined;
    do {
      const page = await repositories.administratorAssignments.list({
        limit: 200,
        ...(after === undefined ? {} : { after }),
      });
      for (const assignment of page.items) {
        if (!isActiveIdentityAdministratorAssignment(assignment)) continue;
        const user = await repositories.users.findById(assignment.userId);
        if (user?.status === "active" && user.kind === "human") count += 1;
      }
      after = page.nextCursor;
    } while (after !== undefined);
    return count;
  }

  #credential(
    user: IdentityUser,
    purpose: SetupCredentialPurpose,
    actorId: UserId,
    createdAt: string,
  ): { readonly raw: string; readonly stored: SetupRecoveryCredential } {
    const bytes = this.#random(this.#credentials.tokenBytes);
    if (bytes.length !== this.#credentials.tokenBytes)
      throw new TypeError("Invalid random source");
    const raw = bytes.toString("base64url");
    const ttl =
      purpose === "setup"
        ? this.#credentials.setupTtlMs
        : this.#credentials.recoveryTtlMs;
    return {
      raw,
      stored: {
        idHash: credentialHash(raw),
        userId: user.id,
        purpose,
        createdAt,
        createdBy: actorId,
        expiresAt: new Date(Date.parse(createdAt) + ttl).toISOString(),
        version: 0,
      },
    };
  }

  async #transaction<T>(
    work: (repositories: IdentityRepositories) => Promise<T>,
  ): Promise<T> {
    try {
      return await this.#database.transaction(work);
    } catch (error) {
      if (
        error instanceof IdentityConflictError ||
        error instanceof IdentityAlreadyExistsError
      )
        throw conflict(error);
      throw error;
    }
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
    actorId: UserId,
    data: JsonObject,
  ): IdentityAuditEvent {
    return {
      id: identityId<"audit-event">(`aud_${this.#id().replaceAll("-", "_")}`),
      type,
      actorId,
      subjectId,
      occurredAt,
      data,
    };
  }
}

export const createIdentityUserLifecycleService = (
  database: IdentityDatabaseAdapter,
  options?: IdentityUserLifecycleServiceOptions,
) => new IdentityUserLifecycleService(database, options);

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

async function requireUser(
  repositories: IdentityRepositories,
  userId: UserId,
): Promise<IdentityUser> {
  const user = await repositories.users.findById(userId);
  if (user === null)
    throw new IdentityServiceError("not_found", "User not found");
  return user;
}

function normalizeDisplayName(value: string): string {
  const result = value.normalize("NFKC").trim();
  if (result.length < 1 || result.length > 100 || /\p{Cc}/u.test(result))
    throw new IdentityServiceError("invalid_input", "Invalid display name");
  return result;
}

function credentialHash(token: string): SetupCredentialHash {
  return tokenHash(token);
}

function safeCredentialHash(token: string): SetupCredentialHash | null {
  return token.length >= 40 &&
    token.length <= 128 &&
    /^[A-Za-z0-9_-]+$/u.test(token)
    ? credentialHash(token)
    : null;
}

function invalidCredential() {
  return new IdentityServiceError(
    "invalid_credential",
    "Setup or recovery credential is invalid or expired",
  );
}

function invalidCredentials() {
  return new IdentityServiceError(
    "invalid_credentials",
    "Login or password is incorrect",
  );
}

function conflict(cause?: unknown) {
  return new IdentityServiceError(
    "conflict",
    "Identity record changed or conflicts with existing state",
    cause === undefined ? undefined : { cause },
  );
}

function finalAdministrator() {
  return new IdentityServiceError(
    "conflict",
    "The final active Identity administrator cannot be removed or disabled",
  );
}
