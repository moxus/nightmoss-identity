import { IdentityStorageError } from "./errors.js";

export interface PageCursor {
  readonly at: string;
  readonly id: string;
}

/** Reads a cursor that came back from a client, so it can contain anything. */
export function decodePageCursor(value: string): PageCursor {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(value, "base64url").toString("utf8"));
  } catch {
    // Handled below, together with valid JSON of the wrong shape.
  }
  const { at, id } = (parsed ?? {}) as { at?: unknown; id?: unknown };
  if (typeof at !== "string" || typeof id !== "string")
    throw new IdentityStorageError("invalid_cursor", "Page cursor is invalid");
  return { at, id };
}
