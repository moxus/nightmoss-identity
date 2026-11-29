import { randomBytes } from "node:crypto";
import { mkdir, open, readFile } from "node:fs/promises";
import { join } from "node:path";
import {
  SigningKeyRotationService,
  type IdentityOidcOptions,
} from "@nightmoss-identity/identity-oidc";
import { FileSigningKeyStore } from "./signing-key-store.js";

export interface IdentitySecrets {
  readonly cookieKeys: readonly [string, string];
  readonly csrfKey: string;
}

const readOrCreateJson = async <T>(
  path: string,
  create: () => T,
  validate: (value: unknown) => value is T,
): Promise<T> => {
  try {
    const value: unknown = JSON.parse(await readFile(path, "utf8"));
    if (!validate(value))
      throw new TypeError(`Invalid Identity material in ${path}`);
    return value;
  } catch (error) {
    if (
      !(error instanceof Error && "code" in error && error.code === "ENOENT")
    ) {
      throw error;
    }
  }

  const value = create();
  let file;
  try {
    file = await open(path, "wx", 0o600);
  } catch (error) {
    if (!(error instanceof Error && "code" in error && error.code === "EEXIST")) {
      throw error;
    }
    const concurrentValue: unknown = JSON.parse(await readFile(path, "utf8"));
    if (!validate(concurrentValue)) {
      throw new TypeError(`Invalid Identity material in ${path}`);
    }
    return concurrentValue;
  }
  try {
    await file.writeFile(`${JSON.stringify(value, null, 2)}\n`, "utf8");
    await file.sync();
  } finally {
    await file.close();
  }
  return value;
};

const isSecrets = (value: unknown): value is IdentitySecrets => {
  if (typeof value !== "object" || value === null) return false;
  const candidate = value as Partial<IdentitySecrets>;
  return (
    Array.isArray(candidate.cookieKeys) &&
    candidate.cookieKeys.length === 2 &&
    candidate.cookieKeys.every(
      (key) => typeof key === "string" && key.length >= 32,
    ) &&
    typeof candidate.csrfKey === "string" &&
    candidate.csrfKey.length >= 32
  );
};


/**
 * Loads (creating on first start) the signing key ring and the cookie and
 * CSRF secrets. Both live in files with mode 0600, outside the database, so a
 * database copy alone cannot forge tokens, sessions or decrypt second factors.
 */
export const loadIdentityMaterial = async (input: {
  readonly keysDirectory: string;
  readonly signingKeyStagingSeconds: number;
  readonly signingKeyVerificationSeconds: number;
}): Promise<{
  readonly jwks: IdentityOidcOptions["jwks"];
  readonly secrets: IdentitySecrets;
}> => {
  await mkdir(input.keysDirectory, { recursive: true, mode: 0o700 });
  const signingKeys = new SigningKeyRotationService(
    new FileSigningKeyStore(join(input.keysDirectory, "signing-key-ring.json")),
    {
      minimumStagingMs: input.signingKeyStagingSeconds * 1_000,
      verificationOverlapMs: input.signingKeyVerificationSeconds * 1_000,
    },
  );
  const [, secrets] = await Promise.all([
    signingKeys.initialize(),
    readOrCreateJson<IdentitySecrets>(
      join(input.keysDirectory, "secrets.json"),
      () => ({
        cookieKeys: [
          randomBytes(48).toString("base64url"),
          randomBytes(48).toString("base64url"),
        ],
        csrfKey: randomBytes(48).toString("base64url"),
      }),
      isSecrets,
    ),
  ]);
  return { jwks: await signingKeys.providerJwks(), secrets };
};
