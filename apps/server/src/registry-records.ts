import {
  authorizationDetailsProblem,
  type AuthorizationDetailsConfiguration,
} from "@nightmoss-identity/identity-oidc";
import { IdentityServiceError } from "@nightmoss-identity/identity-services";

/** A protected API that accepts access tokens from this issuer. */
export interface ResourceConfig {
  /** Short name used when an administrator creates a service-account client. */
  readonly name: string;
  /** Exact RFC 8707 `resource` value clients send. */
  readonly resource: string;
  /** Exact `aud` claim of the issued access tokens. */
  readonly audience: string;
  /** Every scope the resource understands. */
  readonly scopes: readonly string[];
  /** Scopes service accounts (client credentials) may be given. Default: all. */
  readonly serviceAccountScopes: readonly string[];
  /** Scopes self-registered clients (DCR / CIMD) may be given. Default: none. */
  readonly dynamicClientScopes: readonly string[];
  /** Present when people select what each connection may access (RFC 9396). */
  readonly authorizationDetails?: AuthorizationDetailsConfiguration;
}

/** An application registered by an administrator (never self-registered). */
export interface ClientConfig {
  readonly clientId: string;
  readonly name: string;
  readonly redirectUris: readonly string[];
  readonly postLogoutRedirectUris: readonly string[];
  /** Present for confidential clients: `sha256:<base64url digest>`. */
  readonly secretHash?: string;
  readonly applicationType: "web" | "native";
}

type Fields = Readonly<Record<string, unknown>>;

const SCOPE = /^[\x21\x23-\x5B\x5D-\x7E]{1,128}$/u;
const RESERVED_SCOPES = new Set(["openid", "profile", "email", "offline_access"]);
const NAME = /^[a-z][a-z0-9-]{0,62}$/u;
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{2,99}$/u;
const SECRET_HASH = /^sha256:[A-Za-z0-9_-]{43}$/u;

export const invalid = (message: string) =>
  new IdentityServiceError("invalid_input", message);

const string = (value: unknown, field: string): string => {
  if (typeof value !== "string" || value.length === 0)
    throw invalid(`${field} must be a non-empty string`);
  return value;
};

const strings = (value: unknown, field: string, fallback?: readonly string[]) => {
  if (value === undefined && fallback !== undefined) return [...fallback];
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string"))
    throw invalid(`${field} must be a list of strings`);
  return value as string[];
};

const requireAbsoluteUrl = (value: string, field: string): void => {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw invalid(`${field} must be an absolute URL`);
  }
  if (url.hash !== "" || url.username !== "" || url.password !== "")
    throw invalid(`${field} must not contain credentials or a fragment`);
};

/** `null` turns the selection off. */
const parseAuthorizationDetails = (
  value: unknown,
  allowLoopbackHttp: boolean,
): AuthorizationDetailsConfiguration | undefined => {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "object" || Array.isArray(value))
    throw invalid("authorizationDetails must be an object or null");
  const { type, optionsUrl, ...others } = value as Fields;
  if (Object.keys(others).length > 0)
    throw invalid("authorizationDetails accepts only type and optionsUrl");
  const details = {
    type: string(type, "authorizationDetails.type"),
    optionsUrl: string(optionsUrl, "authorizationDetails.optionsUrl"),
  };
  const problem = authorizationDetailsProblem(details, allowLoopbackHttp);
  if (problem !== undefined) throw invalid(problem);
  return details;
};

export const parseResource = (
  source: Fields,
  allowLoopbackHttp = false,
): ResourceConfig => {
  const name = string(source.name, "name");
  if (!NAME.test(name))
    throw invalid(
      "name must start with a lower-case letter and contain at most 63 lower-case letters, digits and dashes",
    );
  const resource = string(source.resource, "resource");
  requireAbsoluteUrl(resource, "resource");
  const audience = string(source.audience ?? resource, "audience");
  const scopes = strings(source.scopes, "scopes");
  if (scopes.length === 0) throw invalid("scopes must not be empty");
  for (const scope of scopes)
    if (!SCOPE.test(scope) || RESERVED_SCOPES.has(scope))
      throw invalid(`scopes contains the invalid or reserved scope "${scope}"`);
  const subset = (field: string, fallback: readonly string[]) => {
    const selected = strings(source[field], field, fallback);
    for (const scope of selected)
      if (!scopes.includes(scope))
        throw invalid(
          `${field} contains "${scope}", which is not one of the resource's scopes`,
        );
    return selected;
  };
  const authorizationDetails = parseAuthorizationDetails(
    source.authorizationDetails,
    allowLoopbackHttp,
  );
  return {
    name,
    resource,
    audience,
    scopes,
    serviceAccountScopes: subset("serviceAccountScopes", scopes),
    dynamicClientScopes: subset("dynamicClientScopes", []),
    ...(authorizationDetails === undefined ? {} : { authorizationDetails }),
  };
};

export const parseApplication = (source: Fields): ClientConfig => {
  const clientId = string(source.clientId, "clientId");
  if (!CLIENT_ID.test(clientId) || clientId.startsWith("svc_"))
    throw invalid(
      'clientId must be 3-100 characters of letters, digits, ".", "_" or "-", and must not start with "svc_"',
    );
  const redirectUris = strings(source.redirectUris, "redirectUris");
  if (redirectUris.length === 0) throw invalid("redirectUris must not be empty");
  for (const uri of redirectUris) requireAbsoluteUrl(uri, "redirectUris");
  const postLogoutRedirectUris = strings(
    source.postLogoutRedirectUris,
    "postLogoutRedirectUris",
    [],
  );
  for (const uri of postLogoutRedirectUris)
    requireAbsoluteUrl(uri, "postLogoutRedirectUris");
  const { secretHash } = source;
  if (
    secretHash !== undefined &&
    (typeof secretHash !== "string" || !SECRET_HASH.test(secretHash))
  )
    throw invalid(
      'secretHash must be "sha256:" followed by the base64url SHA-256 digest of the secret (see "idctl hash-secret")',
    );
  const applicationType =
    source.applicationType ??
    (redirectUris.every((uri) => new URL(uri).protocol === "https:")
      ? "web"
      : "native");
  if (applicationType !== "web" && applicationType !== "native")
    throw invalid('applicationType must be "web" or "native"');
  return {
    clientId,
    name: string(source.name ?? clientId, "name"),
    redirectUris,
    postLogoutRedirectUris,
    ...(secretHash === undefined ? {} : { secretHash }),
    applicationType,
  };
};
