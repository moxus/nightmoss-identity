import { createPrivateKey, randomUUID, sign, type JsonWebKey } from "node:crypto";
import { errors, type JWKS } from "oidc-provider";
import type {
  AuthorizationDetail,
  AuthorizationDetailsConfiguration,
  IdentityResourceServer,
} from "./types.js";

/** The scope of the tokens Identity signs to read a resource's options. */
export const AUTHORIZATION_OPTIONS_SCOPE = "authorization-options:read";
const OPTIONS_TOKEN_SECONDS = 60;
const OPTIONS_TIMEOUT_MS = 5_000;
const OPTIONS_LIMIT_BYTES = 256 * 1_024;
const MAXIMUM_OPTIONS = 500;
const MAXIMUM_ACTIONS = 20;
const DETAIL_FIELDS = new Set(["type", "locations", "identifier", "actions"]);

export const invalidDetails = (message: string): Error => {
  const Constructor = (
    errors as unknown as Record<string, new (description: string) => Error>
  )["InvalidAuthorizationDetails"]!;
  return new Constructor(message);
};

const isText = (value: unknown, maximum: number): value is string =>
  typeof value === "string" &&
  value.length > 0 &&
  value.length <= maximum &&
  value.trim() === value &&
  !/[\u0000-\u001f\u007f]/u.test(value);

const isActions = (value: unknown): value is readonly string[] =>
  Array.isArray(value) &&
  value.length > 0 &&
  value.length <= MAXIMUM_ACTIONS &&
  value.every((action) => isText(action, 100)) &&
  new Set(value).size === value.length;

const isLoopback = (hostname: string): boolean =>
  hostname === "localhost" || hostname === "127.0.0.1" || hostname === "[::1]";

/** Why a configuration cannot be used, or undefined when it can. */
export const authorizationDetailsProblem = (
  value: AuthorizationDetailsConfiguration,
  allowLoopbackHttp: boolean,
): string | undefined => {
  if (!isText(value.type, 2_048) || /\s/u.test(value.type))
    return "The authorization details type must be one identifier without spaces";
  const url = URL.canParse(value.optionsUrl)
    ? new URL(value.optionsUrl)
    : undefined;
  if (
    url === undefined ||
    value.optionsUrl.length > 2_048 ||
    url.username !== "" ||
    url.password !== "" ||
    url.hash !== "" ||
    (url.protocol !== "https:" &&
      !(allowLoopbackHttp && url.protocol === "http:" && isLoopback(url.hostname)))
  )
    return "The authorization options URL must be an HTTPS URL without credentials or fragment";
  return undefined;
};

/** One entry a person can select, for example a folder or a project. */
export interface AuthorizationOption {
  readonly identifier: string;
  readonly name: string;
  /** Ordered: each permission includes the ones before it. */
  readonly actions: readonly string[];
}

export type AuthorizationOptions =
  | { readonly status: "available"; readonly options: readonly AuthorizationOption[] }
  /** The resource does not know this account or gives it nothing. */
  | { readonly status: "refused" }
  | { readonly status: "unavailable"; readonly reason: string };

/**
 * A short-lived RFC 9068 access token for exactly one options URL. It names the
 * person the resource should answer for and is worthless anywhere else.
 */
const optionsToken = (
  jwks: JWKS,
  claims: {
    readonly issuer: string;
    readonly subject: string;
    readonly audience: string;
    readonly authenticationVersion: number | undefined;
  },
): string => {
  const key = jwks.keys.find(
    (candidate) =>
      candidate.kty === "RSA" &&
      typeof (candidate as { readonly d?: unknown }).d === "string" &&
      (candidate.alg === undefined || candidate.alg === "RS256") &&
      (candidate.use === undefined || candidate.use === "sig"),
  );
  if (key === undefined) throw new Error("No RS256 signing key is available");
  const now = Math.floor(Date.now() / 1_000);
  const encode = (value: object): string =>
    Buffer.from(JSON.stringify(value), "utf8").toString("base64url");
  const input = `${encode({
    alg: "RS256",
    typ: "at+jwt",
    ...(key.kid === undefined ? {} : { kid: key.kid }),
  })}.${encode({
    iss: claims.issuer,
    sub: claims.subject,
    aud: claims.audience,
    client_id: claims.issuer,
    scope: AUTHORIZATION_OPTIONS_SCOPE,
    token_use: "access",
    jti: randomUUID(),
    iat: now,
    exp: now + OPTIONS_TOKEN_SECONDS,
    ...(claims.authenticationVersion === undefined
      ? {}
      : { auth_ver: claims.authenticationVersion }),
  })}`;
  const privateKey = createPrivateKey({
    key: key as unknown as JsonWebKey,
    format: "jwk",
  });
  return `${input}.${sign("sha256", Buffer.from(input), privateKey).toString("base64url")}`;
};

const readText = async (response: Response): Promise<string | undefined> => {
  if (response.body === null) return "";
  const chunks: Uint8Array[] = [];
  let size = 0;
  for await (const chunk of response.body as unknown as AsyncIterable<Uint8Array>) {
    size += chunk.byteLength;
    if (size > OPTIONS_LIMIT_BYTES) return undefined;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
};

const parseOptions = (text: string): readonly AuthorizationOption[] | undefined => {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (!Array.isArray(value) || value.length > MAXIMUM_OPTIONS) return undefined;
  const result: AuthorizationOption[] = [];
  for (const entry of value as readonly unknown[]) {
    if (typeof entry !== "object" || entry === null) return undefined;
    const { identifier, name, actions } = entry as Record<string, unknown>;
    if (!isText(identifier, 500) || !isText(name, 500) || !isActions(actions))
      return undefined;
    result.push({ identifier, name, actions: [...actions] });
  }
  return new Set(result.map(({ identifier }) => identifier)).size === result.length
    ? result
    : undefined;
};

/**
 * Asks the resource which entries this person may pass on. The URL comes from
 * the administration, so it may be a private address; redirects are refused
 * because the token must reach nobody else.
 */
export const fetchAuthorizationOptions = async (input: {
  readonly fetch: typeof globalThis.fetch;
  readonly jwks: JWKS;
  readonly issuer: string;
  readonly configuration: AuthorizationDetailsConfiguration;
  readonly account: { readonly id: string; readonly authenticationVersion?: number };
}): Promise<AuthorizationOptions> => {
  const { optionsUrl } = input.configuration;
  try {
    const response = await input.fetch(optionsUrl, {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(OPTIONS_TIMEOUT_MS),
      headers: {
        accept: "application/json",
        authorization: `Bearer ${optionsToken(input.jwks, {
          issuer: input.issuer,
          subject: input.account.id,
          audience: optionsUrl,
          authenticationVersion: input.account.authenticationVersion,
        })}`,
      },
    });
    if (response.status !== 200) {
      await response.body?.cancel();
      return response.status === 403
        ? { status: "refused" }
        : { status: "unavailable", reason: `HTTP status ${response.status}` };
    }
    const text = await readText(response);
    const options = text === undefined ? undefined : parseOptions(text);
    if (options === undefined)
      return { status: "unavailable", reason: "The answer is not a valid list of options" };
    return options.length === 0
      ? { status: "refused" }
      : { status: "available", options };
  } catch (error) {
    return {
      status: "unavailable",
      reason: error instanceof Error ? error.name : "Request failed",
    };
  }
};

/**
 * The entries and permissions that can be offered: what the resource reports,
 * never more than the requested scopes and, if the application asked for
 * specific details, never more than those.
 *
 * A permission that has a scope of the same name (`…:write` for `write`) is
 * offered only together with that scope.
 */
export const offeredOptions = (
  options: readonly AuthorizationOption[],
  resource: IdentityResourceServer,
  scopes: ReadonlySet<string>,
  requested: readonly AuthorizationDetail[] | undefined,
): readonly AuthorizationOption[] => {
  const permittedByScope = (action: string): boolean => {
    const related = resource.scopes.filter((scope) => scope.endsWith(`:${action}`));
    return related.length === 0 || related.some((scope) => scopes.has(scope));
  };
  const offered: AuthorizationOption[] = [];
  for (const option of options) {
    const wanted = requested?.find(
      ({ identifier }) => identifier === option.identifier,
    );
    if (requested !== undefined && wanted === undefined) continue;
    // Every permission includes the ones before it, so the first one that is
    // not permitted ends the list.
    const end = option.actions.findIndex(
      (action) =>
        !permittedByScope(action) ||
        (wanted !== undefined && !wanted.actions.includes(action)),
    );
    const actions = end < 0 ? option.actions : option.actions.slice(0, end);
    if (actions.length > 0) offered.push({ ...option, actions });
  }
  return offered;
};

/** The details in a request parameter that oidc-provider parsed before. */
export const parseDetails = (
  parameter: unknown,
): readonly AuthorizationDetail[] | undefined => {
  if (typeof parameter !== "string") return undefined;
  let value: unknown;
  try {
    value = JSON.parse(parameter);
  } catch {
    throw new errors.InvalidRequest("could not parse the authorization_details parameter JSON");
  }
  if (!Array.isArray(value))
    throw new errors.InvalidRequest("authorization_details parameter should be a JSON array");
  return value.length === 0 ? undefined : (value as AuthorizationDetail[]);
};

/** RFC 9396 section 5: unknown or malformed details are refused, never ignored. */
export const validateDetail = async (
  detail: unknown,
  findResource: (
    indicator: string,
  ) => Promise<IdentityResourceServer | undefined>,
): Promise<AuthorizationDetail> => {
  if (typeof detail !== "object" || detail === null || Array.isArray(detail))
    throw invalidDetails("an authorization detail must be an object");
  const fields = detail as Record<string, unknown>;
  const unknownField = Object.keys(fields).find((field) => !DETAIL_FIELDS.has(field));
  if (unknownField !== undefined)
    throw invalidDetails("an authorization detail contains a field its type does not define");
  const { type, locations, identifier, actions } = fields;
  if (!isText(identifier, 500))
    throw invalidDetails("'identifier' must name exactly one entry");
  if (!isActions(actions))
    throw invalidDetails("'actions' must list at least one action, each once");
  const location: unknown = Array.isArray(locations) ? locations[0] : undefined;
  if (
    !Array.isArray(locations) ||
    locations.length !== 1 ||
    typeof location !== "string"
  )
    throw invalidDetails("'locations' must name exactly one resource");
  const resource = await findResource(location);
  if (resource?.resource !== location || resource.authorizationDetails?.type !== type)
    throw invalidDetails("the resource in 'locations' does not use this type");
  return detail as AuthorizationDetail;
};

const sameEntry = (left: AuthorizationDetail, right: AuthorizationDetail): boolean =>
  left.type === right.type &&
  left.identifier === right.identifier &&
  left.locations[0] === right.locations[0];

export const refuseDuplicates = (details: readonly AuthorizationDetail[]): void => {
  if (
    details.some((detail, index) =>
      details.slice(index + 1).some((other) => sameEntry(detail, other)),
    )
  )
    throw invalidDetails("an entry may appear only once in authorization_details");
};

/** RFC 9396 section 6: a token request can narrow the granted details only. */
export const narrowDetails = (
  granted: readonly AuthorizationDetail[],
  requested: readonly AuthorizationDetail[] | undefined,
): readonly AuthorizationDetail[] => {
  if (requested === undefined) return granted;
  for (const detail of requested) {
    const permitted = granted.find((candidate) => sameEntry(candidate, detail));
    if (
      permitted === undefined ||
      detail.actions.some((action) => !permitted.actions.includes(action))
    )
      throw invalidDetails("the requested authorization_details exceed what was granted");
  }
  return requested;
};

/** The details a token for this resource may carry (RFC 9396 section 9). */
export const detailsForResource = (
  details: readonly AuthorizationDetail[] | undefined,
  resource: IdentityResourceServer,
): readonly AuthorizationDetail[] =>
  (details ?? []).filter(
    (detail) =>
      detail.type === resource.authorizationDetails?.type &&
      detail.locations[0] === resource.resource,
  );

export const refuseEmpty = (details: readonly AuthorizationDetail[]): void => {
  if (details.length === 0)
    throw invalidDetails("the requested authorization_details contain nothing for this resource");
};
