import { createHash } from "node:crypto";
import { identityId } from "@nightmoss-identity/identity-core";

export function tokenHash<Kind extends "session-hash" | "setup-credential-hash">(token: string) {
  const digest = createHash("sha256").update(token).digest("base64url");
  // Keep existing IDs stable. Only previously invalid digests need a prefix.
  return identityId<Kind>(/^[-_]/u.test(digest) ? `h${digest}` : digest);
}
