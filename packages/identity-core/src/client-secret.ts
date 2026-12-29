import { createHash } from "node:crypto";

export const CLIENT_SECRET_HASH_PREFIX = "sha256:";

/**
 * Storage form of a confidential-client secret, and the form a presented
 * secret is compared in. Generated secrets are long and random, so one SHA-256
 * pass is sufficient; no password-style stretching is needed. The admin UI
 * computes the same value in the browser.
 */
export const clientSecretHash = (secret: string): string =>
  `${CLIENT_SECRET_HASH_PREFIX}${createHash("sha256").update(secret).digest("base64url")}`;
