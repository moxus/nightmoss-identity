import { randomUUID } from "node:crypto";
import { mkdir, open, readFile, rename, unlink } from "node:fs/promises";
import { dirname, join } from "node:path";
import {
  SigningKeyRotationError,
  validateSigningKeyRing,
  type SigningKeyRing,
  type SigningKeyStore,
} from "@nightmoss-identity/identity-oidc";

export class FileSigningKeyStore implements SigningKeyStore {
  readonly #path: string;
  readonly #lockPath: string;

  public constructor(path: string) {
    this.#path = path;
    this.#lockPath = `${path}.lock`;
  }

  public async load(): Promise<SigningKeyRing | null> {
    try {
      const value: unknown = JSON.parse(await readFile(this.#path, "utf8"));
      validateSigningKeyRing(value as SigningKeyRing);
      return value as SigningKeyRing;
    } catch (error) {
      if (isFileError(error, "ENOENT")) return null;
      throw error;
    }
  }

  public async compareAndSet(
    value: SigningKeyRing,
    expectedVersion: number | null,
  ): Promise<void> {
    validateSigningKeyRing(value);
    await mkdir(dirname(this.#path), { recursive: true, mode: 0o700 });
    let lock;
    try {
      lock = await open(this.#lockPath, "wx", 0o600);
    } catch (error) {
      if (isFileError(error, "EEXIST"))
        throw new SigningKeyRotationError(
          "conflict",
          `Signing-key store is being changed by another process. If none is running, an earlier change was interrupted: delete ${this.#lockPath} and try again`,
        );
      throw error;
    }
    const temporaryPath = `${this.#path}.${randomUUID()}.tmp`;
    try {
      const current = await this.load();
      if ((current?.version ?? null) !== expectedVersion)
        throw new SigningKeyRotationError(
          "conflict",
          "Signing-key ring changed concurrently",
        );
      const file = await open(temporaryPath, "wx", 0o600);
      try {
        await file.writeFile(`${JSON.stringify(value, null, 2)}\n`, "utf8");
        await file.sync();
      } finally {
        await file.close();
      }
      await rename(temporaryPath, this.#path);
    } finally {
      try {
        await unlink(temporaryPath);
      } catch (error) {
        if (!isFileError(error, "ENOENT")) throw error;
      }
      await lock.close();
      await unlink(this.#lockPath);
    }
  }
}

function isFileError(error: unknown, code: string): boolean {
  return (
    error instanceof Error &&
    "code" in error &&
    (error as Error & { readonly code?: unknown }).code === code
  );
}
