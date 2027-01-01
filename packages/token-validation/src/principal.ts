/** One RFC 9396 authorization detail; its other fields depend on `type`. */
export interface AuthorizationDetail {
  readonly type: string;
  readonly [field: string]: unknown;
}

export interface AccessTokenPrincipal {
  readonly subject: string;
  readonly clientId: string;
  /** Access tokens are accepted only with one exact resource audience. */
  readonly audience: string;
  readonly scopes: readonly string[];
  readonly tokenId: string;
  /** OAuth NumericDate values, in seconds since the Unix epoch. */
  readonly issuedAt: number;
  readonly expiresAt: number;
  /**
   * The subject's authentication version when the token was issued
   * (`auth_ver`). A resource server with access to the account can reject
   * tokens issued before a credential reset.
   */
  readonly authenticationVersion?: number;
  /**
   * RFC 9396 `authorization_details` exactly as issued. Absent when the token
   * carries none. A resource server whose access depends on them must treat an
   * absent or empty list as no access, and refuse types or fields it does not
   * know.
   */
  readonly authorizationDetails?: readonly AuthorizationDetail[];
}

export type TokenValidationErrorCode =
  | "missing_bearer_token"
  | "invalid_bearer_token"
  | "invalid_access_token"
  | "wrong_audience"
  | "insufficient_scope";

/** A deliberately low-detail error safe to map to a resource-server response. */
export class TokenValidationError extends Error {
  public constructor(
    public readonly code: TokenValidationErrorCode,
    message: string,
  ) {
    super(message);
    this.name = "TokenValidationError";
  }
}

/**
 * The signing keys could not be loaded, so nothing is known about the token.
 * Answer 503, not 401: a new sign-in does not help. `cause` holds the failure
 * of the key source and is meant for logs.
 */
export class KeySourceUnavailableError extends Error {
  public constructor(options: ErrorOptions) {
    super("The token signing keys are unavailable", options);
    this.name = "KeySourceUnavailableError";
  }
}

const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]+$/u;

function validateExpectedScope(scope: string): void {
  if (!SCOPE_TOKEN.test(scope))
    throw new TypeError(
      "required scopes must use the OAuth scope-token grammar",
    );
}

export function hasExactAudience(
  principal: AccessTokenPrincipal,
  audience: string,
): boolean {
  return principal.audience === audience;
}

export function requireExactAudience(
  principal: AccessTokenPrincipal,
  audience: string,
): void {
  if (!hasExactAudience(principal, audience)) {
    throw new TokenValidationError(
      "wrong_audience",
      "The access token is not intended for this resource",
    );
  }
}

export function hasRequiredScopes(
  principal: AccessTokenPrincipal,
  requiredScopes: Iterable<string>,
): boolean {
  const granted = new Set(principal.scopes);
  for (const scope of requiredScopes) {
    validateExpectedScope(scope);
    if (!granted.has(scope)) return false;
  }
  return true;
}

export function requireScopes(
  principal: AccessTokenPrincipal,
  requiredScopes: Iterable<string>,
): void {
  if (!hasRequiredScopes(principal, requiredScopes)) {
    throw new TokenValidationError(
      "insufficient_scope",
      "The access token lacks a required scope",
    );
  }
}
