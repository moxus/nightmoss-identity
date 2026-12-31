import { argon2, randomBytes, timingSafeEqual } from "node:crypto";
import type { PasswordCredential, UserId } from "@nightmoss-identity/identity-core";
import { isCommonPassword } from "./common-passwords.js";
import { IdentityServiceError } from "./errors.js";

export interface PasswordHashingOptions {
  readonly memoryKiB: number;
  readonly passes: number;
  readonly parallelism: number;
  readonly tagLength: number;
  readonly saltLength: number;
}
export const MINIMUM_PASSWORD_LENGTH = 12;
export const MAXIMUM_PASSWORD_BYTES = 1024;

export const DEFAULT_PASSWORD_HASHING_OPTIONS: PasswordHashingOptions =
  Object.freeze({
    memoryKiB: 65_536,
    passes: 3,
    parallelism: 4,
    tagLength: 32,
    saltLength: 16,
  });

export function validatePasswordHashingOptions(
  value: PasswordHashingOptions,
): void {
  if (
    !Number.isInteger(value.memoryKiB) ||
    value.memoryKiB < 8192 ||
    value.memoryKiB > 1_048_576 ||
    value.memoryKiB <= 8 * value.parallelism
  )
    throw new TypeError("Invalid Argon2 memory");
  if (!Number.isInteger(value.passes) || value.passes < 2 || value.passes > 10)
    throw new TypeError("Invalid Argon2 passes");
  if (
    !Number.isInteger(value.parallelism) ||
    value.parallelism < 2 ||
    value.parallelism > 16
  )
    throw new TypeError("Invalid Argon2 parallelism");
  if (
    !Number.isInteger(value.tagLength) ||
    value.tagLength < 16 ||
    value.tagLength > 64
  )
    throw new TypeError("Invalid Argon2 tag length");
  if (
    !Number.isInteger(value.saltLength) ||
    value.saltLength < 16 ||
    value.saltLength > 64
  )
    throw new TypeError("Invalid Argon2 salt length");
}
const derive = (
  password: string,
  salt: Buffer,
  options: PasswordHashingOptions,
): Promise<Buffer> =>
  new Promise((resolve, reject) => {
    argon2(
      "argon2id",
      {
        message: Buffer.from(password),
        nonce: salt,
        parallelism: options.parallelism,
        tagLength: options.tagLength,
        memory: options.memoryKiB,
        passes: options.passes,
      },
      (error, key) => (error === null ? resolve(key) : reject(error)),
    );
  });
export function validatePassword(password: string, login: string): void {
  if (password.length < MINIMUM_PASSWORD_LENGTH)
    throw new IdentityServiceError(
      "weak_password",
      `Password must contain at least ${MINIMUM_PASSWORD_LENGTH} characters`,
    );
  if (Buffer.byteLength(password) > MAXIMUM_PASSWORD_BYTES)
    throw new IdentityServiceError(
      "weak_password",
      `Password must not exceed ${MAXIMUM_PASSWORD_BYTES} bytes`,
    );
  if (password !== password.trim())
    throw new IdentityServiceError(
      "weak_password",
      "Password must not start or end with whitespace",
    );
  const classes = [/\p{Ll}/u, /\p{Lu}/u, /\p{N}/u, /[^\p{L}\p{N}\s]/u].filter(
    (value) => value.test(password),
  ).length;
  const comparable = password.normalize("NFKC").toLowerCase();
  // A name of two or three letters turns up in good passwords by chance.
  const containsLogin = [login, login.split("@")[0] ?? login].some(
    (name) => name.length >= 4 && comparable.includes(name),
  );
  if (classes < 3 || containsLogin)
    throw new IdentityServiceError(
      "weak_password",
      "Password must use at least three of lowercase, uppercase, numbers, and symbols and must not contain the login name",
    );
  if (isCommonPassword(password))
    throw new IdentityServiceError(
      "weak_password",
      "Password is too common; use several unrelated words or a generated password",
    );
}
export async function hashPassword(
  userId: UserId,
  password: string,
  changedAt: string,
  options: PasswordHashingOptions,
  random: (size: number) => Buffer = (size) => randomBytes(size),
): Promise<PasswordCredential> {
  validatePasswordHashingOptions(options);
  const salt = random(options.saltLength);
  return {
    userId,
    algorithm: "argon2id",
    parameters: {
      memoryKiB: options.memoryKiB,
      passes: options.passes,
      parallelism: options.parallelism,
      tagLength: options.tagLength,
    },
    salt: salt.toString("base64url"),
    hash: (await derive(password, salt, options)).toString("base64url"),
    changedAt,
    version: 0,
  };
}
export async function verifyPassword(
  password: string,
  credential: PasswordCredential,
): Promise<boolean> {
  try {
    const options = {
      ...credential.parameters,
      saltLength: Buffer.from(credential.salt, "base64url").length,
    };
    validatePasswordHashingOptions(options);
    const expected = Buffer.from(credential.hash, "base64url");
    const actual = await derive(
      password,
      Buffer.from(credential.salt, "base64url"),
      options,
    );
    return (
      expected.length === actual.length && timingSafeEqual(expected, actual)
    );
  } catch {
    return false;
  }
}
export async function consumePasswordVerificationTime(
  password: string,
  options: PasswordHashingOptions,
): Promise<void> {
  await derive(password, Buffer.alloc(options.saltLength, 0xa5), options);
}
