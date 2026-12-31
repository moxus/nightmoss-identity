import type { IssuedCredential } from "./api";

export type Issued =
  | { kind: "credential"; credential: IssuedCredential }
  | { kind: "client"; title: string; clientId: string; secret: string };

/** Values shown only once. They stay until dismissed, whatever page is open. */
export const issued: Issued[] = $state([]);
