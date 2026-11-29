export type IdentityStorageErrorCode =
  | "already_exists"
  | "conflict"
  | "invalid_cursor"
  | "not_found"
  | "unavailable"
  | "unsupported_version";

export class IdentityStorageError extends Error {
  public constructor(
    public readonly code: IdentityStorageErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "IdentityStorageError";
  }
}

export class IdentityAlreadyExistsError extends IdentityStorageError {
  public constructor(
    message = "Identity record already exists",
    options?: ErrorOptions,
  ) {
    super("already_exists", message, options);
    this.name = "IdentityAlreadyExistsError";
  }
}

export class IdentityConflictError extends IdentityStorageError {
  public constructor(
    message = "Identity record changed",
    options?: ErrorOptions,
  ) {
    super("conflict", message, options);
    this.name = "IdentityConflictError";
  }
}

export class IdentityNotFoundError extends IdentityStorageError {
  public constructor(
    message = "Identity record does not exist",
    options?: ErrorOptions,
  ) {
    super("not_found", message, options);
    this.name = "IdentityNotFoundError";
  }
}
