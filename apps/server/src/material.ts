import { hkdfSync, randomBytes, randomUUID } from "node:crypto";
import { link, mkdir, open, readFile, unlink } from "node:fs/promises";
import { join } from "node:path";
import {
  SigningKeyRotationService,
  type IdentityOidcOptions,
} from "@nightmoss-identity/identity-oidc";
import { FileSigningKeyStore } from "./signing-key-store.js";

export interface IdentitySecrets {
  readonly cookieKeys: readonly [string, string];
  readonly csrfKey: string;
  readonly separateTotpKey?: true;
}

const readOrCreateJson = async <T>(
  path: string,
  create: () => T | Promise<T>,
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

  const value = await create();
  const temporary = path + "." + randomUUID() + ".tmp";
  const file = await open(temporary, "wx", 0o600);
  try {
    try {
      await file.writeFile(JSON.stringify(value) + "\n", "utf8");
      await file.sync();
    } finally {
      await file.close();
    }
    try {
      await link(temporary, path);
      return value;
    } catch (error) {
      if (!(error instanceof Error && "code" in error && error.code === "EEXIST")) throw error;
      const winner: unknown = JSON.parse(await readFile(path, "utf8"));
      if (!validate(winner)) throw new TypeError(`Invalid Identity material in ${path}`);
      return winner;
    }
  } finally {
    await unlink(temporary);
  }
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


interface SigningKeyConfiguration {
  readonly keysDirectory: string;
  readonly signingKeyStagingSeconds: number;
  readonly signingKeyVerificationSeconds: number;
}

export const signingKeyRotation = (
  input: SigningKeyConfiguration,
): SigningKeyRotationService =>
  new SigningKeyRotationService(
    new FileSigningKeyStore(join(input.keysDirectory, "signing-key-ring.json")),
    {
      minimumStagingMs: input.signingKeyStagingSeconds * 1_000,
      verificationOverlapMs: input.signingKeyVerificationSeconds * 1_000,
    },
  );

/**
 * Loads (creating on first start) the signing key ring and the cookie and
 * CSRF secrets. Both live in files with mode 0600, outside the database, so a
 * database copy alone cannot forge tokens, sessions or decrypt second factors.
 */
export const loadIdentityMaterial = async (input: SigningKeyConfiguration): Promise<{
  readonly jwks: IdentityOidcOptions["jwks"];
  readonly secrets: IdentitySecrets;
  readonly totpEncryptionKey: Buffer;
}> => {
  await mkdir(input.keysDirectory, { recursive: true, mode: 0o700 });
  const signingKeys = signingKeyRotation(input);
  const keyFile = join(input.keysDirectory, "totp-key.json");
  const isTotpKey = (value: unknown): value is string =>
    typeof value === "string" && /^[A-Za-z0-9_-]{43}$/u.test(value) &&
    Buffer.from(value, "base64url").toString("base64url") === value;
  const [, secrets] = await Promise.all([
    signingKeys.initialize(),
    readOrCreateJson<IdentitySecrets>(
      join(input.keysDirectory, "secrets.json"),
      async () => {
        await readOrCreateJson(keyFile, () => randomBytes(32).toString("base64url"), isTotpKey);
        return {
          separateTotpKey: true,
          cookieKeys: [
            randomBytes(48).toString("base64url"),
            randomBytes(48).toString("base64url"),
          ],
          csrfKey: randomBytes(48).toString("base64url"),
        };
      },
      isSecrets,
    ),
  ]);
  const totpKey = await readOrCreateJson(keyFile, () => {
    if (secrets.separateTotpKey) throw new Error("Missing Identity TOTP encryption key");
    // Preserve previously encrypted enrollments on the first upgraded startup.
    return Buffer.from(hkdfSync("sha256", secrets.csrfKey, Buffer.alloc(0), "nightmoss-totp-secret-v1", 32)).toString("base64url");
  }, isTotpKey);
  return { jwks: await signingKeys.providerJwks(), secrets, totpEncryptionKey: Buffer.from(totpKey, "base64url") };
};
