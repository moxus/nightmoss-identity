import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import type {
  IdentityDatabaseAdapter,
  OAuthArtifact,
  UserId,
} from "@nightmoss-identity/identity-core";

/** Storage model of a time-based one-time-password enrolment. */
export const TOTP_CREDENTIAL_MODEL = "TotpCredential";

const STEP_SECONDS = 30;
const DIGITS = 6;
const RECOVERY_CODES = 10;
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export interface TotpServiceOptions {
  /** 32-byte key that encrypts authenticator secrets at rest. */
  readonly encryptionKey: Buffer;
  /** Name shown by the authenticator app next to the account. */
  readonly issuerName: string;
  readonly now?: () => Date;
  readonly randomBytes?: (size: number) => Buffer;
}

export interface TotpEnrollment {
  /** Base32 secret for manual entry. */
  readonly secret: string;
  /** `otpauth://` URI understood by authenticator apps. */
  readonly uri: string;
  /**
   * The secret, encrypted for this account and its current credentials. The
   * caller keeps it for `resumeEnrollment` and `confirmEnrollment`; nothing is
   * stored before the enrolment is confirmed.
   */
  readonly enrollment: string;
}

const base32Encode = (value: Buffer): string => {
  let bits = "";
  for (const byte of value) bits += byte.toString(2).padStart(8, "0");
  let result = "";
  for (let index = 0; index < bits.length; index += 5)
    result += BASE32[Number.parseInt(bits.slice(index, index + 5).padEnd(5, "0"), 2)];
  return result;
};

const base32Decode = (value: string): Buffer => {
  let bits = "";
  for (const character of value) {
    const index = BASE32.indexOf(character);
    if (index === -1) throw new TypeError("Invalid base32 value");
    bits += index.toString(2).padStart(5, "0");
  }
  const bytes: number[] = [];
  for (let index = 0; index + 8 <= bits.length; index += 8)
    bytes.push(Number.parseInt(bits.slice(index, index + 8), 2));
  return Buffer.from(bytes);
};

/** RFC 4226 / RFC 6238 code for one time step (HMAC-SHA-1, six digits). */
export const totpCode = (secret: string, counter: number): string => {
  const message = Buffer.alloc(8);
  message.writeBigUInt64BE(BigInt(counter));
  const digest = createHmac("sha1", base32Decode(secret)).update(message).digest();
  const offset = (digest[digest.length - 1] ?? 0) & 0x0f;
  const binary = digest.readUInt32BE(offset) & 0x7fffffff;
  return (binary % 10 ** DIGITS).toString().padStart(DIGITS, "0");
};

const sameText = (left: string, right: string): boolean => {
  const a = Buffer.from(left, "utf8");
  const b = Buffer.from(right, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
};

const recoveryHash = (code: string): string =>
  createHash("sha256").update(code).digest("base64url");

const normalizeRecoveryCode = (value: string): string =>
  value.toUpperCase().replace(/[^A-Z2-7]/gu, "");

/** Binds an encrypted, unconfirmed secret to an account and its credentials. */
const enrollmentContext = (userId: UserId, version: number): Buffer =>
  Buffer.from(JSON.stringify(["totp-enrollment", userId, version]), "utf8");

interface StoredTotp {
  readonly secret: string;
  readonly confirmed: boolean;
  readonly lastCounter: number;
  readonly recovery: readonly string[];
}

/**
 * Second factor for password logins: time-based one-time passwords with
 * single-use recovery codes. The authenticator secret is encrypted at rest,
 * recovery codes are stored as digests, and every accepted code is remembered
 * so it cannot be replayed inside its validity window.
 */
export class TotpService {
  readonly #database: IdentityDatabaseAdapter;
  readonly #key: Buffer;
  readonly #issuerName: string;
  readonly #now: () => Date;
  readonly #random: (size: number) => Buffer;

  public constructor(
    database: IdentityDatabaseAdapter,
    options: TotpServiceOptions,
  ) {
    if (options.encryptionKey.length !== 32)
      throw new TypeError("TOTP encryption key must be 32 bytes");
    this.#database = database;
    this.#key = options.encryptionKey;
    this.#issuerName = options.issuerName;
    this.#now = options.now ?? (() => new Date());
    this.#random = options.randomBytes ?? randomBytes;
  }

  public async isEnrolled(userId: UserId): Promise<boolean> {
    const artifact = await this.#database.reads.oauthArtifacts.find(
      TOTP_CREDENTIAL_MODEL,
      userId,
    );
    return artifact !== null && this.#read(artifact).confirmed;
  }

  /**
   * Starts an enrolment with a new secret. Every start is independent, so
   * whoever else knows the password never sees the secret shown here. It only
   * becomes a login requirement once `confirmEnrollment` has seen a valid code.
   */
  public async beginEnrollment(
    userId: UserId,
    accountLabel: string,
    expectedVersion?: number,
  ): Promise<TotpEnrollment> {
    const version = await this.#enrollableVersion(userId, expectedVersion);
    const secret = base32Encode(this.#random(20));
    return this.#describe(
      secret,
      accountLabel,
      this.#encrypt(secret, enrollmentContext(userId, version)),
    );
  }

  /** Shows a started enrolment again, for example after a wrong code. */
  public async resumeEnrollment(
    userId: UserId,
    accountLabel: string,
    enrollment: string,
    expectedVersion?: number,
  ): Promise<TotpEnrollment> {
    const version = await this.#enrollableVersion(userId, expectedVersion);
    const secret = this.#decrypt(enrollment, enrollmentContext(userId, version));
    return this.#describe(secret, accountLabel, enrollment);
  }

  /** Returns the recovery codes exactly once, or null for a wrong code. */
  public async confirmEnrollment(
    userId: UserId,
    enrollment: string,
    code: string,
    expectedVersion?: number,
  ): Promise<readonly string[] | null> {
    return this.#database.transaction(async (repositories) => {
      const current = await repositories.oauthArtifacts.find(
        TOTP_CREDENTIAL_MODEL,
        userId,
      );
      if (current?.payload.confirmed === true) return null;
      const user = await repositories.users.findById(userId);
      if (user?.status !== "active" ||
          (expectedVersion !== undefined && expectedVersion !== user.authenticationVersion)) return null;
      let secret: string;
      try {
        secret = this.#decrypt(enrollment, enrollmentContext(userId, user.authenticationVersion));
      } catch {
        return null;
      }
      const counter = this.#matchingCounter({ secret, lastCounter: 0 }, code);
      if (counter === null) return null;
      const codes = Array.from({ length: RECOVERY_CODES }, () =>
        base32Encode(this.#random(7)).slice(0, 10),
      );
      const now = this.#now().toISOString();
      await this.#write(
        repositories.oauthArtifacts,
        {
          model: TOTP_CREDENTIAL_MODEL,
          id: userId,
          payload: {},
          createdAt: now,
          updatedAt: now,
          version: 0,
        },
        {
          secret,
          confirmed: true,
          lastCounter: counter,
          recovery: codes.map(recoveryHash),
        },
      );
      return codes.map((value) => `${value.slice(0, 5)}-${value.slice(5)}`);
    });
  }

  /** Accepts a current authenticator code or an unused recovery code. */
  public async verify(userId: UserId, code: string): Promise<boolean> {
    return this.#database.transaction(async (repositories) => {
      const current = await repositories.oauthArtifacts.find(
        TOTP_CREDENTIAL_MODEL,
        userId,
      );
      if (current === null) return false;
      const stored = this.#read(current);
      if (!stored.confirmed) return false;
      const counter = this.#matchingCounter(stored, code);
      if (counter !== null) {
        await this.#write(repositories.oauthArtifacts, current, {
          ...stored,
          lastCounter: counter,
        });
        return true;
      }
      const recovery = normalizeRecoveryCode(code);
      if (recovery.length !== 10) return false;
      const digest = recoveryHash(recovery);
      const remaining = stored.recovery.filter(
        (candidate) => !sameText(candidate, digest),
      );
      if (remaining.length === stored.recovery.length) return false;
      await this.#write(repositories.oauthArtifacts, current, {
        ...stored,
        recovery: remaining,
      });
      return true;
    });
  }

  /** Removes the enrolment, for example after an administrator recovery. */
  public async reset(userId: UserId): Promise<void> {
    await this.#database.transaction(async (repositories) => {
      await repositories.oauthArtifacts.destroy(TOTP_CREDENTIAL_MODEL, userId);
    });
  }

  /** The credential version an enrolment is bound to; throws when none may start. */
  async #enrollableVersion(
    userId: UserId,
    expectedVersion: number | undefined,
  ): Promise<number> {
    if (await this.isEnrolled(userId))
      throw new TypeError("A second factor is already enrolled");
    const user = await this.#database.reads.users.findById(userId);
    if (user?.status !== "active" || (expectedVersion !== undefined && expectedVersion !== user.authenticationVersion))
      throw new TypeError("Account changed during enrollment");
    return user.authenticationVersion;
  }

  #describe(secret: string, accountLabel: string, enrollment: string): TotpEnrollment {
    const label = encodeURIComponent(`${this.#issuerName}:${accountLabel}`);
    return {
      secret,
      uri: `otpauth://totp/${label}?secret=${secret}&issuer=${encodeURIComponent(this.#issuerName)}&algorithm=SHA1&digits=${DIGITS}&period=${STEP_SECONDS}`,
      enrollment,
    };
  }

  #matchingCounter(
    stored: Pick<StoredTotp, "secret" | "lastCounter">,
    code: string,
  ): number | null {
    const candidate = code.replace(/\s/gu, "");
    if (!/^\d{6}$/u.test(candidate)) return null;
    const current = Math.floor(this.#now().getTime() / 1_000 / STEP_SECONDS);
    // One step of clock drift either way; never a step that was used before.
    for (const counter of [current, current - 1, current + 1]) {
      if (
        counter > stored.lastCounter &&
        sameText(totpCode(stored.secret, counter), candidate)
      )
        return counter;
    }
    return null;
  }

  #read(artifact: OAuthArtifact): StoredTotp {
    const payload = artifact.payload as Record<string, unknown>;
    return {
      secret: this.#decrypt(String(payload.secret)),
      confirmed: payload.confirmed === true,
      lastCounter:
        typeof payload.lastCounter === "number" ? payload.lastCounter : 0,
      recovery: Array.isArray(payload.recovery)
        ? payload.recovery.filter(
            (value): value is string => typeof value === "string",
          )
        : [],
    };
  }

  async #write(
    artifacts: IdentityDatabaseAdapter["reads"]["oauthArtifacts"],
    current: OAuthArtifact,
    next: StoredTotp,
  ): Promise<void> {
    await artifacts.upsert({
      ...current,
      payload: {
        secret: this.#encrypt(next.secret),
        confirmed: next.confirmed,
        lastCounter: next.lastCounter,
        recovery: [...next.recovery],
      },
      updatedAt: this.#now().toISOString(),
    });
  }

  #encrypt(secret: string, context?: Buffer): string {
    const nonce = this.#random(12);
    const cipher = createCipheriv("aes-256-gcm", this.#key, nonce);
    if (context !== undefined) cipher.setAAD(context);
    const body = Buffer.concat([cipher.update(secret, "utf8"), cipher.final()]);
    return Buffer.concat([nonce, cipher.getAuthTag(), body]).toString(
      "base64url",
    );
  }

  #decrypt(value: string, context?: Buffer): string {
    const raw = Buffer.from(value, "base64url");
    const decipher = createDecipheriv(
      "aes-256-gcm",
      this.#key,
      raw.subarray(0, 12),
      { authTagLength: 16 },
    );
    if (context !== undefined) decipher.setAAD(context);
    decipher.setAuthTag(raw.subarray(12, 28));
    return Buffer.concat([
      decipher.update(raw.subarray(28)),
      decipher.final(),
    ]).toString("utf8");
  }
}

export const createTotpService = (
  database: IdentityDatabaseAdapter,
  options: TotpServiceOptions,
) => new TotpService(database, options);
