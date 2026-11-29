export type IdentityServiceErrorCode =
  | "bootstrap_unavailable"
  | "conflict"
  | "forbidden"
  | "invalid_credential"
  | "invalid_credentials"
  | "invalid_input"
  | "invalid_session"
  | "not_found"
  | "weak_password";
export class IdentityServiceError extends Error {
  public constructor(
    public readonly code: IdentityServiceErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "IdentityServiceError";
  }
}
