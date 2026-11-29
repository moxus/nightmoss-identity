export type IdentityId<Kind extends string> = string & {
  readonly __identityKind: Kind;
};

export function identityId<Kind extends string>(
  value: string,
): IdentityId<Kind> {
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{2,199}$/u.test(value)) {
    throw new TypeError(
      "Identity identifiers must contain 3-200 URL-safe characters",
    );
  }
  return value as IdentityId<Kind>;
}

export type UserId = IdentityId<"user">;
export type SessionHash = IdentityId<"session-hash">;
export type SetupCredentialHash = IdentityId<"setup-credential-hash">;
export type AuditEventId = IdentityId<"audit-event">;
export type Instant = string;
export type JsonPrimitive = string | number | boolean | null;
export type JsonValue =
  | JsonPrimitive
  | readonly JsonValue[]
  | { readonly [key: string]: JsonValue };
export type JsonObject = { readonly [key: string]: JsonValue };

export interface IdentityUser {
  readonly id: UserId;
  readonly normalizedLogin: string;
  readonly displayName: string;
  readonly status: "pending-setup" | "active" | "disabled";
  readonly kind: "human" | "service";
  readonly authenticationVersion: number;
  readonly createdAt: Instant;
  readonly updatedAt: Instant;
  readonly version: number;
}

interface IdentityAdministratorAssignmentBase {
  /** Identity administrator authority is global and never scoped to application data. */
  readonly scope: "global";
  readonly role: "identity-administrator";
  readonly userId: UserId;
  readonly assignedAt: Instant;
  /**
   * Absent only for the initial assignment created through guarded bootstrap.
   */
  readonly assignedBy?: UserId;
  readonly version: number;
}

export interface ActiveIdentityAdministratorAssignment
  extends IdentityAdministratorAssignmentBase {
  readonly status: "active";
}

export interface RevokedIdentityAdministratorAssignment
  extends IdentityAdministratorAssignmentBase {
  readonly status: "revoked";
  readonly revokedAt: Instant;
  readonly revokedBy: UserId;
}

/**
 * The sole source of Identity administrative authority for a user.
 *
 * OAuth scopes and application memberships deliberately cannot represent this role.
 * At most one current assignment exists for each user.
 */
export type IdentityAdministratorAssignment =
  | ActiveIdentityAdministratorAssignment
  | RevokedIdentityAdministratorAssignment;

export function isActiveIdentityAdministratorAssignment(
  assignment: IdentityAdministratorAssignment | null | undefined,
): assignment is ActiveIdentityAdministratorAssignment {
  return assignment?.status === "active";
}

export interface Argon2idParameters {
  readonly memoryKiB: number;
  readonly passes: number;
  readonly parallelism: number;
  readonly tagLength: number;
}

export interface PasswordCredential {
  readonly userId: UserId;
  readonly algorithm: "argon2id";
  readonly parameters: Argon2idParameters;
  readonly salt: string;
  readonly hash: string;
  readonly changedAt: Instant;
  readonly version: number;
}

export type SetupCredentialPurpose = "setup" | "recovery";

export interface SetupRecoveryCredential {
  /** SHA-256 of the opaque credential; raw credentials are never persisted. */
  readonly idHash: SetupCredentialHash;
  readonly userId: UserId;
  readonly purpose: SetupCredentialPurpose;
  readonly createdAt: Instant;
  readonly createdBy: UserId;
  readonly expiresAt: Instant;
  readonly consumedAt?: Instant;
  readonly revokedAt?: Instant;
  readonly version: number;
}

export interface BrowserSession {
  /** SHA-256 of the opaque cookie token; raw tokens are never persisted. */
  readonly idHash: SessionHash;
  readonly userId: UserId;
  readonly authenticationVersion: number;
  readonly createdAt: Instant;
  readonly lastSeenAt: Instant;
  readonly expiresAt: Instant;
  readonly revokedAt?: Instant;
  readonly version: number;
}

/** Generic durable record matching oidc-provider's Adapter persistence needs. */
export interface OAuthArtifact {
  readonly model: string;
  readonly id: string;
  readonly payload: JsonObject;
  /** Stable owning account when this artifact represents account state. */
  readonly accountId?: UserId;
  readonly expiresAt?: Instant;
  readonly consumedAt?: Instant;
  readonly grantId?: string;
  readonly userCode?: string;
  readonly uid?: string;
  readonly createdAt: Instant;
  readonly updatedAt: Instant;
  readonly version: number;
}

export interface IdentityAuditEvent {
  readonly id: AuditEventId;
  readonly type: string;
  readonly actorId?: UserId;
  readonly subjectId?: string;
  readonly occurredAt: Instant;
  readonly data: JsonObject;
}

export interface PageRequest {
  readonly limit: number;
  readonly after?: string;
}

/** Both audit orderings use occurrence time, then ID, in the same direction. */
export interface AuditPageRequest extends PageRequest {
  readonly order?: "asc" | "desc";
}

export interface Page<T> {
  readonly items: readonly T[];
  readonly nextCursor?: string;
}

export interface IdentityStorageHealth {
  readonly status: "healthy" | "degraded" | "unhealthy";
  readonly checkedAt: Instant;
  readonly details?: Readonly<Record<string, string | number | boolean>>;
}
