import { createHash } from "node:crypto";
import type { AdapterPayload } from "oidc-provider";
import type { OidcArtifactStore } from "./types.js";

const CLIENT_SECRET_HASH_PREFIX = "sha256:";

/**
 * Storage form of a confidential-client secret. Secrets are 48 random bytes,
 * so one SHA-256 pass is sufficient; no password-style stretching is needed.
 * `@nightmoss-identity/identity-services` writes the same format and must stay in agreement.
 */
export const hashClientSecret = (secret: string): string =>
  secret.startsWith(CLIENT_SECRET_HASH_PREFIX)
    ? secret
    : `${CLIENT_SECRET_HASH_PREFIX}${createHash("sha256").update(secret).digest("base64url")}`;

export const isHashedClientSecret = (value: unknown): value is string =>
  typeof value === "string" && value.startsWith(CLIENT_SECRET_HASH_PREFIX);

/**
 * Rewrites an HTTP Basic client secret to its storage hash. oidc-provider
 * compares the presented secret with the stored value, so the stored hash is
 * never itself usable as a credential: every presented value is hashed first.
 * Returns undefined when the header is not a well-formed Basic credential.
 */
export const hashBasicAuthorization = (header: string): string | undefined => {
  const parts = header.split(" ");
  if (parts.length !== 2 || parts[0]?.toLowerCase() !== "basic") return undefined;
  const decoded = Buffer.from(parts[1] ?? "", "base64").toString("utf8");
  const separator = decoded.indexOf(":");
  if (separator === -1) return undefined;
  let secret: string;
  try {
    // RFC 6749 section 2.3.1: both parts are form-urlencoded.
    secret = decodeURIComponent(
      decoded.slice(separator + 1).replace(/\+/gu, "%20"),
    );
  } catch {
    return undefined;
  }
  if (secret.length === 0) return undefined;
  const hashed = createHash("sha256").update(secret).digest("base64url");
  return `Basic ${Buffer.from(
    `${decoded.slice(0, separator)}:${encodeURIComponent(`${CLIENT_SECRET_HASH_PREFIX}${hashed}`)}`,
    "utf8",
  ).toString("base64")}`;
};

/** Models whose adapter identifier is the bearer credential itself. */
const BEARER_ID_MODELS = new Set([
  "AccessToken",
  "AuthorizationCode",
  "ClientCredentials",
  "RefreshToken",
]);

const TOKEN_ID_HASH_PREFIX = "h1.";

const hashTokenId = (id: string): string =>
  `${TOKEN_ID_HASH_PREFIX}${createHash("sha256").update(id).digest("base64url")}`;

/**
 * Keeps bearer credentials out of storage. Authorization codes, refresh tokens
 * and opaque access tokens are looked up by their own value, and oidc-provider
 * repeats that value as `jti` inside the payload. Both are replaced by a
 * SHA-256 digest on the way in and restored on the way out, so a database or
 * backup read no longer yields usable tokens.
 *
 * Sessions and interactions are not covered: their identifiers are only
 * accepted together with a cookie signature made with keys that are not in the
 * database.
 *
 * Rows written before this wrapper existed are found under their raw
 * identifier once and rewritten in hashed form.
 */
export const withHashedTokenIds = (
  store: OidcArtifactStore,
): OidcArtifactStore => {
  const hashed = (model: string) => BEARER_ID_MODELS.has(model);
  const outward = (
    payload: AdapterPayload,
    id: string,
  ): AdapterPayload =>
    payload.jti === undefined ? payload : { ...payload, jti: id };
  const inward = (payload: AdapterPayload, id: string): AdapterPayload =>
    payload.jti === undefined ? payload : { ...payload, jti: hashTokenId(id) };

  return {
    async upsert(value) {
      if (!hashed(value.model)) return store.upsert(value);
      await store.upsert({
        ...value,
        id: hashTokenId(value.id),
        payload: inward(value.payload, value.id),
      });
    },
    async find(model, id) {
      if (!hashed(model)) return store.find(model, id);
      const storageId = hashTokenId(id);
      const found = await store.find(model, storageId);
      if (found !== null)
        return { ...found, id, payload: outward(found.payload, id) };
      // A stored digest must never work as a credential: without this guard
      // the fallback below would find the hashed row under its own id.
      if (id.startsWith(TOKEN_ID_HASH_PREFIX)) return null;
      const legacy = await store.find(model, id);
      if (
        legacy === null ||
        (legacy.payload.jti !== undefined && legacy.payload.jti !== id)
      )
        return null;
      const { consumed: _consumed, ...payload } = legacy.payload;
      await store.upsert({
        model,
        id: storageId,
        payload: inward(payload, id),
        ...(legacy.expiresAt === undefined
          ? {}
          : { expiresAt: legacy.expiresAt }),
      });
      if (typeof legacy.payload.consumed === "number")
        await store.consume(
          model,
          storageId,
          new Date(legacy.payload.consumed * 1_000),
        );
      await store.destroy(model, id);
      return legacy;
    },
    findByUserCode: (model, userCode) => store.findByUserCode(model, userCode),
    findByUid: (model, uid) => store.findByUid(model, uid),
    async consume(model, id, consumedAt) {
      await store.consume(model, hashed(model) ? hashTokenId(id) : id, consumedAt);
    },
    async destroy(model, id) {
      await store.destroy(model, hashed(model) ? hashTokenId(id) : id);
    },
    revokeByGrantId: (model, grantId) => store.revokeByGrantId(model, grantId),
    ...(store.deleteExpired === undefined
      ? {}
      : { deleteExpired: (before: Date) => store.deleteExpired!(before) }),
  };
};
