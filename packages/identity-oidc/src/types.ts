import type { LoginBranding } from "@nightmoss-identity/http-kit/identity-page";
import type { AdapterPayload, ClientMetadata, JWKS } from "oidc-provider";

export type MaybePromise<T> = T | Promise<T>;

export interface IdentityAccount {
  readonly id: string;
  readonly login: string;
  readonly displayName: string;
  readonly status: "active" | "disabled" | "pending-setup";
  /**
   * Increases whenever the account's credentials are reset. Issued access
   * tokens carry it as `auth_ver` so resource servers can reject older ones.
   */
  readonly authenticationVersion?: number;
}

export interface IdentityEnrollment {
  readonly secret: string;
  readonly uri: string;
  /** The secret in a form only the implementation can read; travels in the form. */
  readonly enrollment: string;
}

/** Second login factor (authenticator app) offered after the password. */
export interface IdentitySecondFactor {
  isEnrolled(accountId: string): Promise<boolean>;
  /**
   * Starts an enrolment with a new secret on every call. It is not yet a login
   * requirement.
   */
  beginEnrollment(
    accountId: string,
    login: string,
    authenticationVersion?: number,
  ): Promise<IdentityEnrollment>;
  /** Shows the enrolment again that `beginEnrollment` returned. */
  resumeEnrollment(
    accountId: string,
    login: string,
    enrollment: string,
    authenticationVersion?: number,
  ): Promise<IdentityEnrollment>;
  /** Returns one-time recovery codes, or null when the code was wrong. */
  confirmEnrollment(
    accountId: string,
    enrollment: string,
    code: string,
    authenticationVersion?: number,
  ): Promise<readonly string[] | null>;
  /** Accepts a current code or an unused recovery code exactly once. */
  verify(accountId: string, code: string): Promise<boolean>;
}

export interface IdentityAccountDirectory {
  authenticatePassword(
    login: string,
    password: string,
  ): Promise<IdentityAccount | null>;
  findAccountById(id: string): Promise<IdentityAccount | null>;
}

export interface OidcArtifact {
  readonly model: string;
  readonly id: string;
  readonly payload: AdapterPayload;
  readonly expiresAt?: Date;
}

/**
 * Adapter-neutral persistence required by oidc-provider. Implementations must
 * make upsert/consume/destroy atomic for a model/id pair.
 */
export interface OidcArtifactStore {
  upsert(value: OidcArtifact): Promise<void>;
  /**
   * Replaces an artifact only while it still exists, atomically, so that a late
   * write cannot bring back what was revoked meanwhile. Returns false otherwise.
   */
  update(value: OidcArtifact): Promise<boolean>;
  find(model: string, id: string): Promise<OidcArtifact | null>;
  findByUserCode(model: string, userCode: string): Promise<OidcArtifact | null>;
  findByUid(model: string, uid: string): Promise<OidcArtifact | null>;
  /** Only the first consumer succeeds. Return false or throw for a missing or spent row. */
  consume(model: string, id: string, consumedAt: Date): Promise<boolean | void>;
  destroy(model: string, id: string): Promise<void>;
  revokeByGrantId(model: string, grantId: string): Promise<void>;
  /**
   * Removes artifacts whose expiry lies before the given instant and returns
   * how many were removed. Optional so embedders without durable storage can
   * omit it; the runtime store implements it and runs it periodically.
   */
  deleteExpired?(before: Date): Promise<number>;
}

/**
 * RFC 9396: lets people choose, per connection, which entries of a resource an
 * application may use.
 */
export interface AuthorizationDetailsConfiguration {
  /** The `type` the resource expects in `authorization_details`. */
  readonly type: string;
  /**
   * Where the resource lists the entries an account may pass on. Identity
   * calls it with a token that is valid for this URL only.
   */
  readonly optionsUrl: string;
}

/** One selected entry, in the exact form tokens carry it. */
export interface AuthorizationDetail {
  readonly type: string;
  readonly locations: readonly string[];
  readonly identifier: string;
  readonly actions: readonly string[];
}

export interface IdentityResourceServer {
  /** Operator-provided name and permission descriptions shown during consent. */
  readonly name?: string;
  readonly allowedClientIds?: readonly string[];
  readonly scopeDescriptions?: Readonly<Record<string, string>>;
  /** Exact RFC 8707 resource parameter accepted from clients. */
  readonly resource: string;
  /** Exact JWT audience emitted for the resource server. */
  readonly audience: string;
  readonly scopes: readonly string[];
  readonly serviceAccountScopes?: readonly string[];
  /**
   * Scopes a self-registered client (Dynamic Client Registration or a Client
   * ID Metadata Document) may be granted on this resource. Such clients are
   * created by anyone on the internet, so the default is none: only clients
   * registered by an Identity administrator can reach
   * the resource unless it opts in here.
   */
  readonly dynamicClientScopes?: readonly string[];
  /**
   * With this set, every connection to the resource needs its own selection on
   * the consent page, and no token is issued without one.
   */
  readonly authorizationDetails?: AuthorizationDetailsConfiguration;
}

export interface IdentityOidcOptions {
  readonly issuer: string;
  readonly jwks: JWKS;
  /** At least two high-entropy values; used by oidc-provider cookie signing. */
  readonly cookieKeys: readonly string[];
  /** Separate high-entropy key for interaction form CSRF tokens. */
  readonly interactionCsrfKey: string;
  readonly resources: readonly IdentityResourceServer[];
  readonly findLoginBranding?: (clientId: string) => Promise<LoginBranding | undefined>;
  readonly loginBranding?: ReadonlyMap<string, LoginBranding>;
  readonly staticClients?: readonly ClientMetadata[];
  readonly findManagedClient?: (id: string) => Promise<ClientMetadata | undefined>;
  /** Live human entitlement for this resource indicator. Machine credentials use their own binding. */
  readonly canAccessResource?: (accountId: string, indicator: string) => Promise<boolean>;
  readonly findManagedResource?: (indicator: string) => Promise<IdentityResourceServer | undefined>;
  readonly listManagedResources?: () => Promise<readonly IdentityResourceServer[]>;
  readonly accessTokenTtlSeconds?: number;
  /**
   * How long a connection may stay unused: every refresh issues a new refresh
   * token with this lifetime. Defaults to 30 days.
   */
  readonly refreshTokenTtlSeconds?: number;
  /**
   * How long a connection lasts after consent, however often it is refreshed.
   * At least `refreshTokenTtlSeconds`. Defaults to one year.
   */
  readonly grantTtlSeconds?: number;
  readonly allowDynamicRegistration?: boolean;
  /** Enables Client ID Metadata Document clients. Defaults to true. */
  readonly allowClientMetadataDocuments?: boolean;
  /**
   * Decides per metadata URL whether it may be fetched. Runs before any
   * outbound request; return false for hosts outside the deployment's policy.
   */
  readonly allowClientMetadataUrl?: (url: URL) => MaybePromise<boolean>;
  /**
   * Private-use URI schemes a self-registered native client may use for its
   * redirect, in addition to reverse-domain schemes (which contain a dot, as
   * RFC 8252 section 7.1 requires). Defaults to `cursor` and `vscode`.
   */
  readonly nativeRedirectSchemes?: readonly string[];
  /** Enables the second login factor. Without it logins are password-only. */
  readonly secondFactor?: IdentitySecondFactor;
  /**
   * Requires every person to use a second factor; accounts without one enrol
   * during their next login. Default false: enrolment is offered, not forced.
   */
  readonly requireSecondFactor?: boolean;
  /**
   * Failed logins per account within 15 minutes before further attempts are
   * refused for 15 minutes. A browser that signed in to the account before is
   * exempt, so an attacker cannot lock the owner out. Default 10.
   */
  readonly loginFailureLimit?: number;
  /**
   * Lifetime of a dynamically registered client that nobody has authorized
   * yet. Defaults to one day.
   */
  readonly unusedDynamicClientTtlSeconds?: number;
  /** Injectable for deterministic CIMD tests and controlled outbound policy. */
  readonly fetch?: typeof globalThis.fetch;
  /** Reads the authorization options of resources. Injectable for tests. */
  readonly authorizationOptionsFetch?: typeof globalThis.fetch;
  readonly secureCookies?: boolean;
  readonly audit?: (event: IdentityOidcAuditEvent) => void;
}

export interface IdentityClientRegistrationAuditEvent {
  readonly event: "oauth.client.registered";
  readonly outcome: "success";
  readonly clientId: string;
  readonly clientName: string;
  readonly redirectUris: readonly string[];
  readonly requestId: string;
  readonly method: "POST";
  readonly route: string;
  readonly ip: string;
  readonly userAgent?: string;
}

export type IdentityOidcAuditEvent =
  | IdentityLoginAuditEvent
  | IdentityClientRegistrationAuditEvent;

export interface IdentityLoginAuditEvent {
  readonly event: "auth.login";
  readonly outcome: "success" | "failure";
  readonly reason?:
    | "invalid_csrf"
    | "invalid_credentials"
    | "invalid_second_factor"
    | "throttled";
  readonly actorId?: string;
  readonly requestId: string;
  readonly method: "POST";
  readonly route: string;
  readonly ip: string;
  readonly userAgent?: string;
  readonly durationMs: number;
}

export interface IdentityOidcRuntime {
  readonly issuer: string;
  readonly provider: import("oidc-provider").default;
  registerHttp(app: import("fastify").FastifyInstance): Promise<void>;
}
