import { randomUUID } from "node:crypto";
import type { AdapterPayload, ResponseType } from "oidc-provider";
import type { OidcArtifactStore } from "./types.js";

export class DynamicRegistrationError extends Error {
  readonly name = "DynamicRegistrationError";

  constructor(
    readonly code: "invalid_client_metadata" | "invalid_redirect_uri",
    message: string,
  ) {
    super(message);
  }
}

const ALLOWED_KEYS = new Set([
  "application_type",
  "client_name",
  "client_uri",
  "contacts",
  "grant_types",
  "logo_uri",
  "policy_uri",
  "post_logout_redirect_uris",
  "redirect_uris",
  "response_types",
  "scope",
  "software_id",
  "software_version",
  "token_endpoint_auth_method",
  "tos_uri",
]);

const stringArray = (
  value: unknown,
  name: string,
  minimum = 1,
  maximum = 10,
): string[] => {
  if (
    !Array.isArray(value) ||
    value.length < minimum ||
    value.length > maximum ||
    value.some((item) => typeof item !== "string" || item.length === 0)
  ) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      `${name} must be an array containing ${minimum} to ${maximum} strings`,
    );
  }
  return value;
};

const optionalHttpsUrl = (value: unknown, name: string): string | undefined => {
  if (value === undefined) return undefined;
  if (typeof value !== "string" || value.length > 2_048) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      `${name} is invalid`,
    );
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      `${name} is invalid`,
    );
  }
  if (
    url.protocol !== "https:" ||
    url.username !== "" ||
    url.password !== "" ||
    url.hash !== ""
  ) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      `${name} must be an HTTPS URL without credentials or a fragment`,
    );
  }
  return url.href;
};

const optionalString = (value: unknown, name: string): string | undefined => {
  if (value === undefined) return undefined;
  if (
    typeof value !== "string" ||
    value.trim().length === 0 ||
    value.length > 2_048
  ) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      `${name} is invalid`,
    );
  }
  return value;
};

/** Private-use schemes accepted without a reverse-domain name. */
export const DEFAULT_NATIVE_REDIRECT_SCHEMES: readonly string[] = [
  "cursor",
  "vscode",
];

const redirectUri = (
  value: string,
  applicationType: "native" | "web",
  nativeSchemes: ReadonlySet<string>,
): string => {
  if (value.length > 2_048) {
    throw new DynamicRegistrationError(
      "invalid_redirect_uri",
      "redirect_uris contains an oversized URI",
    );
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new DynamicRegistrationError(
      "invalid_redirect_uri",
      "redirect_uris contains an invalid URI",
    );
  }
  const loopback =
    applicationType === "native" &&
    (url.hostname === "localhost" ||
      url.hostname === "127.0.0.1" ||
      url.hostname === "[::1]");
  const privateUseScheme =
    applicationType === "native" &&
    url.protocol !== "http:" &&
    url.protocol !== "https:" &&
    url.protocol !== "file:" &&
    url.protocol !== "data:" &&
    url.protocol !== "javascript:" &&
    /^[a-z][a-z0-9+.-]*:$/u.test(url.protocol) &&
    // A private-use scheme hands the authorization code to whichever local
    // application claimed it. Reverse-domain names (RFC 8252 section 7.1)
    // are owned by their domain; anything else must be explicitly allowed.
    (url.protocol.includes(".") ||
      nativeSchemes.has(url.protocol.slice(0, -1))) &&
    (url.hostname.length > 0 || url.pathname.startsWith("/"));
  if (
    (!loopback && url.protocol !== "https:" && !privateUseScheme) ||
    (loopback && url.protocol !== "http:" && url.protocol !== "https:") ||
    url.username !== "" ||
    url.password !== "" ||
    url.hash !== ""
  ) {
    throw new DynamicRegistrationError(
      "invalid_redirect_uri",
      "Redirect URIs must be HTTPS, HTTP loopback callbacks, or native private-use callbacks, and must not contain credentials or fragments",
    );
  }
  return url.href;
};

/**
 * Applies the redirect rules every self-registered client is held to, whether
 * it registered itself or published a metadata document, and returns the
 * normalized values. Throws a DynamicRegistrationError for a violation.
 */
export const publicClientRedirects = (
  redirectUris: readonly string[],
  postLogoutRedirectUris: readonly string[] | undefined,
  applicationType: "native" | "web",
  nativeSchemes: ReadonlySet<string>,
) => {
  const redirects = redirectUris.map((value) =>
    redirectUri(value, applicationType, nativeSchemes),
  );
  // Post-logout destinations follow redirect URI rules and must stay on an
  // origin the client already proved it controls through a redirect URI, so
  // RP-initiated logout cannot become an open redirect.
  // Private-use schemes have an opaque ("null") origin; compare scheme+host.
  const originKey = (value: string): string => {
    const url = new URL(value);
    return url.origin === "null" ? `${url.protocol}//${url.host}` : url.origin;
  };
  const redirectOrigins = new Set(redirects.map(originKey));
  const postLogoutRedirects = postLogoutRedirectUris?.map((value) => {
    const normalized = redirectUri(value, applicationType, nativeSchemes);
    if (!redirectOrigins.has(originKey(normalized)))
      throw new DynamicRegistrationError(
        "invalid_client_metadata",
        "post_logout_redirect_uris must share an origin with redirect_uris",
      );
    return normalized;
  });
  return { redirects, postLogoutRedirects };
};

const exactSet = (
  value: unknown,
  name: string,
  allowed: readonly string[],
  fallback: readonly string[],
): string[] => {
  if (value === undefined) return [...fallback];
  const values = stringArray(value, name);
  if (values.some((item) => !allowed.includes(item))) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      `${name} contains an unsupported value`,
    );
  }
  return values;
};

export const registerPublicClient = async (
  store: OidcArtifactStore,
  input: unknown,
  allowedScopes: ReadonlySet<string>,
  expiresAt?: Date,
  nativeSchemes: ReadonlySet<string> = new Set(DEFAULT_NATIVE_REDIRECT_SCHEMES),
): Promise<Record<string, unknown>> => {
  if (typeof input !== "object" || input === null || Array.isArray(input)) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      "Registration metadata must be a JSON object",
    );
  }
  const metadata = input as Record<string, unknown>;
  const unknownKey = Object.keys(metadata).find(
    (key) => !ALLOWED_KEYS.has(key),
  );
  if (unknownKey !== undefined) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      `Unsupported client metadata: ${unknownKey}`,
    );
  }

  const applicationType =
    metadata.application_type === undefined
      ? "native"
      : metadata.application_type === "native" ||
          metadata.application_type === "web"
        ? metadata.application_type
        : null;
  if (applicationType === null) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      "application_type must be native or web",
    );
  }
  const { redirects, postLogoutRedirects } = publicClientRedirects(
    stringArray(metadata.redirect_uris, "redirect_uris"),
    metadata.post_logout_redirect_uris === undefined
      ? undefined
      : stringArray(
          metadata.post_logout_redirect_uris,
          "post_logout_redirect_uris",
        ),
    applicationType,
    nativeSchemes,
  );
  const grantTypes = exactSet(
    metadata.grant_types,
    "grant_types",
    ["authorization_code", "refresh_token"],
    ["authorization_code", "refresh_token"],
  );
  if (
    grantTypes.includes("refresh_token") &&
    !grantTypes.includes("authorization_code")
  ) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      "refresh_token requires authorization_code",
    );
  }
  const responseTypes = exactSet(
    metadata.response_types,
    "response_types",
    ["code"],
    ["code"],
  );
  if (
    metadata.token_endpoint_auth_method !== undefined &&
    metadata.token_endpoint_auth_method !== "none"
  ) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      "Dynamically registered interactive clients must use token_endpoint_auth_method none",
    );
  }
  const clientName =
    metadata.client_name === undefined ? "MCP client" : metadata.client_name;
  if (
    typeof clientName !== "string" ||
    clientName.trim().length === 0 ||
    clientName.length > 200
  ) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      "client_name is invalid",
    );
  }
  const scopes =
    metadata.scope === undefined
      ? undefined
      : typeof metadata.scope === "string"
        ? metadata.scope.split(/\s+/u).filter(Boolean)
        : null;
  if (
    scopes === null ||
    scopes?.some((scope) => !allowedScopes.has(scope)) === true
  ) {
    throw new DynamicRegistrationError(
      "invalid_client_metadata",
      "scope contains an unsupported value",
    );
  }
  const contacts =
    metadata.contacts === undefined
      ? undefined
      : stringArray(metadata.contacts, "contacts", 1, 5);
  const clientId = randomUUID();
  const registered: AdapterPayload = {
    client_id: clientId,
    client_name: clientName.trim(),
    application_type: applicationType,
    redirect_uris: redirects,
    ...(postLogoutRedirects === undefined
      ? {}
      : { post_logout_redirect_uris: postLogoutRedirects }),
    grant_types: grantTypes,
    response_types: responseTypes as ResponseType[],
    token_endpoint_auth_method: "none",
    ...(scopes === undefined ? {} : { scope: scopes.join(" ") }),
    ...(contacts === undefined ? {} : { contacts }),
    ...(["software_id", "software_version"] as const).reduce<
      Record<string, string>
    >((result, name) => {
      const value = optionalString(metadata[name], name);
      if (value !== undefined) result[name] = value;
      return result;
    }, {}),
    ...(["client_uri", "logo_uri", "policy_uri", "tos_uri"] as const).reduce<
      Record<string, string>
    >((result, name) => {
      const value = optionalHttpsUrl(metadata[name], name);
      if (value !== undefined) result[name] = value;
      return result;
    }, {}),
  };
  await store.upsert({
    model: "Client",
    id: clientId,
    payload: registered,
    ...(expiresAt === undefined ? {} : { expiresAt }),
  });
  return {
    ...registered,
    client_id_issued_at: Math.floor(Date.now() / 1_000),
  };
};
