import type { JsonWebKey } from "node:crypto";
import type { JWKS } from "oidc-provider";

import { generateDevelopmentJwks } from "./keys.js";

export type SigningKeyStatus = "staged" | "active" | "retiring";

export interface ManagedSigningKey {
  readonly kid: string;
  readonly status: SigningKeyStatus;
  readonly privateJwk: JsonWebKey;
  readonly createdAt: string;
  readonly activatedAt?: string;
  readonly retireAfter?: string;
}

interface RotationAuditEvent {
  readonly version: number;
  readonly action: "stage" | "activate" | "retire";
  readonly kid: string;
  readonly at: string;
  readonly actor: "host-operator";
}

export interface SigningKeyRing {
  readonly rotationAudit?: readonly RotationAuditEvent[];
  readonly format: 1;
  readonly version: number;
  readonly keys: readonly ManagedSigningKey[];
}

/**
 * Production deployments can implement this port with a KMS, HSM or secret
 * store. compareAndSet must atomically reject a stale expected version.
 */
export interface SigningKeyStore {
  load(): Promise<SigningKeyRing | null>;
  compareAndSet(
    value: SigningKeyRing,
    expectedVersion: number | null,
  ): Promise<void>;
}

export interface SigningKeyRotationOptions {
  readonly minimumStagingMs: number;
  readonly verificationOverlapMs: number;
  readonly now?: () => Date;
  readonly generateJwks?: () => JWKS;
}

export class SigningKeyRotationError extends Error {
  public constructor(
    public readonly code:
      | "conflict"
      | "invalid_key_ring"
      | "key_not_found"
      | "invalid_transition"
      | "staging_incomplete"
      | "verification_incomplete",
    message: string,
  ) {
    super(message);
    this.name = "SigningKeyRotationError";
  }
}

export class SigningKeyRotationService {
  readonly #store: SigningKeyStore;
  readonly #minimumStagingMs: number;
  readonly #verificationOverlapMs: number;
  readonly #now: () => Date;
  readonly #generate: () => JWKS;

  public constructor(
    store: SigningKeyStore,
    options: SigningKeyRotationOptions,
  ) {
    if (
      !Number.isSafeInteger(options.minimumStagingMs) ||
      options.minimumStagingMs < 0 ||
      !Number.isSafeInteger(options.verificationOverlapMs) ||
      options.verificationOverlapMs < 1
    )
      throw new TypeError("Invalid signing-key rotation intervals");
    this.#store = store;
    this.#minimumStagingMs = options.minimumStagingMs;
    this.#verificationOverlapMs = options.verificationOverlapMs;
    this.#now = options.now ?? (() => new Date());
    this.#generate = options.generateJwks ?? generateDevelopmentJwks;
  }

  public async initialize(): Promise<SigningKeyRing> {
    const current = await this.#store.load();
    if (current !== null) {
      validateSigningKeyRing(current);
      return current;
    }
    const now = this.#instant();
    const key = generatedKey(this.#generate());
    const ring: SigningKeyRing = {
      format: 1,
      version: 0,
      keys: [
        {
          kid: key.kid,
          status: "active",
          privateJwk: key,
          createdAt: now,
          activatedAt: now,
        },
      ],
    };
    try {
      await this.#store.compareAndSet(ring, null);
      return ring;
    } catch (error) {
      if (
        !(error instanceof SigningKeyRotationError) ||
        error.code !== "conflict"
      )
        throw error;
      const winner = await this.#store.load();
      if (winner === null) throw error;
      validateSigningKeyRing(winner);
      return winner;
    }
  }

  /**
   * Adds a published-but-not-signing key. Deploy/reload every Identity
   * instance after this step so JWKS caches can learn the key before activation.
   */
  public async stage(): Promise<SigningKeyRing> {
    const current = await this.current();
    if (current.keys.some(({ status }) => status === "staged"))
      throw new SigningKeyRotationError(
        "invalid_transition",
        "A staged signing key already exists",
      );
    const key = generatedKey(this.#generate());
    if (current.keys.some(({ kid }) => kid === key.kid))
      throw new SigningKeyRotationError(
        "conflict",
        "Generated signing key identifier already exists",
      );
    return this.#save(current, [
      ...current.keys,
      {
        kid: key.kid,
        status: "staged",
        privateJwk: key,
        createdAt: this.#instant(),
      },
    ], "stage", key.kid);
  }

  /**
   * Makes a staged key the signer and keeps the old signer published until
   * every token it issued must have expired.
   */
  public async activate(kid: string): Promise<SigningKeyRing> {
    const current = await this.current();
    const staged = current.keys.find((key) => key.kid === kid);
    if (staged === undefined)
      throw new SigningKeyRotationError("key_not_found", "Signing key not found");
    if (staged.status !== "staged")
      throw new SigningKeyRotationError(
        "invalid_transition",
        "Only a staged signing key can be activated",
      );
    const now = this.#nowValue();
    if (now.getTime() - Date.parse(staged.createdAt) < this.#minimumStagingMs)
      throw new SigningKeyRotationError(
        "staging_incomplete",
        "Signing key has not completed its publication staging interval",
      );
    const retireAfter = new Date(
      now.getTime() + this.#verificationOverlapMs,
    ).toISOString();
    const activatedAt = now.toISOString();
    return this.#save(
      current,
      current.keys.map((key): ManagedSigningKey => {
        if (key.kid === kid)
          return { ...key, status: "active", activatedAt };
        if (key.status === "active")
          return { ...key, status: "retiring", retireAfter };
        return key;
      }),
      "activate", kid,
    );
  }

  public async retire(kid: string): Promise<SigningKeyRing> {
    const current = await this.current();
    const target = current.keys.find((key) => key.kid === kid);
    if (target === undefined)
      throw new SigningKeyRotationError("key_not_found", "Signing key not found");
    if (target.status !== "retiring" || target.retireAfter === undefined)
      throw new SigningKeyRotationError(
        "invalid_transition",
        "Only a retiring signing key can be removed",
      );
    if (this.#nowValue().getTime() < Date.parse(target.retireAfter))
      throw new SigningKeyRotationError(
        "verification_incomplete",
        "Signing key must remain published until its verification interval ends",
      );
    return this.#save(
      current,
      current.keys.filter((key) => key.kid !== kid),
      "retire", kid,
    );
  }

  public async providerJwks(): Promise<JWKS> {
    return signingKeyRingJwks(await this.current());
  }

  /** The ring including private keys. Never log or print it as a whole. */
  public async current(): Promise<SigningKeyRing> {
    const current = await this.#store.load();
    if (current === null)
      throw new SigningKeyRotationError(
        "invalid_key_ring",
        "Signing-key ring has not been initialized",
      );
    validateSigningKeyRing(current);
    return current;
  }

  async #save(
    current: SigningKeyRing,
    keys: readonly ManagedSigningKey[],
    action: RotationAuditEvent["action"],
    kid: string,
  ): Promise<SigningKeyRing> {
    const next: SigningKeyRing = {
      rotationAudit: [...(current.rotationAudit ?? []), {
        version: current.version + 1, action, kid, at: this.#instant(), actor: "host-operator",
      }],
      format: 1 as const,
      version: current.version + 1,
      keys,
    };
    validateSigningKeyRing(next);
    await this.#store.compareAndSet(next, current.version);
    return next;
  }

  #nowValue(): Date {
    const now = this.#now();
    if (Number.isNaN(now.getTime())) throw new TypeError("Invalid clock");
    return now;
  }

  #instant(): string {
    return this.#nowValue().toISOString();
  }
}

export function signingKeyRingJwks(ring: SigningKeyRing): JWKS {
  validateSigningKeyRing(ring);
  const rank = { active: 0, staged: 1, retiring: 2 } as const;
  return {
    keys: [...ring.keys]
      .sort((left, right) => rank[left.status] - rank[right.status])
      .map(({ privateJwk }) => ({ ...privateJwk })),
  };
}

export function validateSigningKeyRing(
  value: SigningKeyRing,
): asserts value is SigningKeyRing {
  if (
    value.format !== 1 ||
    !Number.isSafeInteger(value.version) ||
    value.version < 0 ||
    !Array.isArray(value.keys) ||
    value.keys.length < 1 ||
    value.keys.filter(({ status }) => status === "active").length !== 1 ||
    value.keys.filter(({ status }) => status === "staged").length > 1
  )
    throw invalidRing();
  if (value.rotationAudit !== undefined) {
    if (!Array.isArray(value.rotationAudit) || value.rotationAudit.length > value.version) throw invalidRing();
    for (const [i, event] of value.rotationAudit.entries()) {
      if (!event || event.version !== value.version - value.rotationAudit.length + i + 1 ||
          event.actor !== "host-operator" || !["stage", "activate", "retire"].includes(event.action) ||
          typeof event.kid !== "string" || !validInstant(event.at)) throw invalidRing();
    }
  }
  const kids = new Set<string>();
  for (const key of value.keys) {
    if (
      typeof key.kid !== "string" ||
      key.kid.length < 3 ||
      kids.has(key.kid) ||
      !["staged", "active", "retiring"].includes(key.status) ||
      !validInstant(key.createdAt) ||
      (key.activatedAt !== undefined && !validInstant(key.activatedAt)) ||
      (key.retireAfter !== undefined && !validInstant(key.retireAfter)) ||
      key.privateJwk.kid !== key.kid ||
      key.privateJwk.alg !== "RS256" ||
      key.privateJwk.use !== "sig" ||
      key.privateJwk.kty !== "RSA" ||
      typeof key.privateJwk.d !== "string"
    )
      throw invalidRing();
    if (
      (key.status === "staged" &&
        (key.activatedAt !== undefined || key.retireAfter !== undefined)) ||
      (key.status === "active" &&
        (key.activatedAt === undefined || key.retireAfter !== undefined)) ||
      (key.status === "retiring" &&
        (key.activatedAt === undefined || key.retireAfter === undefined))
    )
      throw invalidRing();
    kids.add(key.kid);
  }
}

function generatedKey(jwks: JWKS): JsonWebKey & { readonly kid: string } {
  const key = jwks.keys[0] as JsonWebKey | undefined;
  if (
    jwks.keys.length !== 1 ||
    key === undefined ||
    typeof key.kid !== "string" ||
    typeof key.d !== "string"
  )
    throw new TypeError("Signing-key generator must return one private JWK");
  return key as JsonWebKey & { readonly kid: string };
}

function validInstant(value: string): boolean {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    !Number.isNaN(Date.parse(value))
  );
}

function invalidRing(): SigningKeyRotationError {
  return new SigningKeyRotationError(
    "invalid_key_ring",
    "Signing-key ring is invalid",
  );
}
