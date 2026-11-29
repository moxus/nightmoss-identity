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
  SetupCredentialHash,
  SetupRecoveryCredential,
  SessionHash,
  UserId,
} from "./types.js";

/** Fresh stores already use assigned-only defaults. Older stores receive this
 * marker after the registry has snapshotted their configured and managed resources. */
export function resourceAccessMigrationMarker(now = new Date().toISOString()): OAuthArtifact {
  return { model: "ResourceAccessMigration", id: "v1", payload: {}, version: 0, createdAt: now, updatedAt: now };
}

export interface IdentityUserRepository {
  insert(value: IdentityUser): Promise<IdentityUser>;
  findById(id: UserId): Promise<IdentityUser | null>;
  findByNormalizedLogin(normalizedLogin: string): Promise<IdentityUser | null>;
  compareAndSet(
    value: IdentityUser,
    expectedVersion: number,
  ): Promise<IdentityUser>;
  list(page: PageRequest): Promise<Page<IdentityUser>>;
}

export interface PasswordCredentialRepository {
  findByUserId(userId: UserId): Promise<PasswordCredential | null>;
  insert(value: PasswordCredential): Promise<PasswordCredential>;
  compareAndSet(
    value: PasswordCredential,
    expectedVersion: number,
  ): Promise<PasswordCredential>;
}

export interface IdentityAdministratorAssignmentRepository {
  insert(
    value: IdentityAdministratorAssignment,
  ): Promise<IdentityAdministratorAssignment>;
  findByUserId(
    userId: UserId,
  ): Promise<IdentityAdministratorAssignment | null>;
  compareAndSet(
    value: IdentityAdministratorAssignment,
    expectedVersion: number,
  ): Promise<IdentityAdministratorAssignment>;
  list(page: PageRequest): Promise<Page<IdentityAdministratorAssignment>>;
}

export interface SetupRecoveryCredentialRepository {
  insert(value: SetupRecoveryCredential): Promise<SetupRecoveryCredential>;
  findByHash(
    idHash: SetupCredentialHash,
  ): Promise<SetupRecoveryCredential | null>;
  /**
   * Consumes a live credential exactly once. Expired, revoked, consumed or
   * missing credentials return null without changing storage.
   */
  consume(
    idHash: SetupCredentialHash,
    consumedAt: string,
  ): Promise<SetupRecoveryCredential | null>;
  revokeAllForUser(userId: UserId, revokedAt: string): Promise<number>;
  listByUser(
    userId: UserId,
    page: PageRequest,
  ): Promise<Page<SetupRecoveryCredential>>;
}

export interface BrowserSessionRepository {
  insert(value: BrowserSession): Promise<BrowserSession>;
  findByHash(idHash: SessionHash): Promise<BrowserSession | null>;
  compareAndSet(
    value: BrowserSession,
    expectedVersion: number,
  ): Promise<BrowserSession>;
  revokeAllForUser(userId: UserId, revokedAt: string): Promise<number>;
}

export interface OAuthArtifactRepository {
  insert(value: OAuthArtifact): Promise<OAuthArtifact>;
  listByModel(model: string, page: PageRequest): Promise<Page<OAuthArtifact>>;
  upsert(value: OAuthArtifact): Promise<OAuthArtifact>;
  find(model: string, id: string): Promise<OAuthArtifact | null>;
  listByAccount(
    accountId: UserId,
    model: string,
    page: PageRequest,
  ): Promise<Page<OAuthArtifact>>;
  findByUserCode(
    model: string,
    userCode: string,
  ): Promise<OAuthArtifact | null>;
  findByUid(model: string, uid: string): Promise<OAuthArtifact | null>;
  consume(
    model: string,
    id: string,
    consumedAt: string,
  ): Promise<OAuthArtifact | null>;
  destroy(model: string, id: string): Promise<boolean>;
  revokeByGrantId(grantId: string): Promise<number>;
  revokeForAccount(accountId: UserId): Promise<number>;
  /**
   * Removes every artifact whose `expiresAt` lies before the given instant
   * and returns how many were removed. Artifacts without an expiry stay.
   */
  deleteExpired(before: string): Promise<number>;
}

export interface IdentityAuditRepository {
  append(value: IdentityAuditEvent): Promise<IdentityAuditEvent>;
  list(page: AuditPageRequest): Promise<Page<IdentityAuditEvent>>;
}

export interface IdentityRepositories {
  readonly users: IdentityUserRepository;
  readonly administratorAssignments: IdentityAdministratorAssignmentRepository;
  readonly passwordCredentials: PasswordCredentialRepository;
  readonly setupCredentials: SetupRecoveryCredentialRepository;
  readonly browserSessions: BrowserSessionRepository;
  readonly oauthArtifacts: OAuthArtifactRepository;
  readonly audit: IdentityAuditRepository;
}

export interface IdentityDatabaseAdapter {
  readonly reads: IdentityRepositories;
  initialize(): Promise<void>;
  health(): Promise<IdentityStorageHealth>;
  transaction<T>(
    work: (repositories: IdentityRepositories) => Promise<T>,
  ): Promise<T>;
  close(): Promise<void>;
}
