import {
  createRemoteJWKSet,
  errors,
  jwtVerify,
  type JWTVerifyGetKey,
} from "jose";
import { KeySourceUnavailableError, TokenValidationError } from "./principal.js";
import type {
  AccessTokenPrincipal,
  AuthorizationDetail,
  TokenValidationErrorCode,
} from "./principal.js";

export type AccessTokenKeyResolver = JWTVerifyGetKey;

export interface RemoteJwksConfiguration {
  readonly uri: string | URL;
  readonly cacheMaxAgeMs?: number;
  readonly cooldownDurationMs?: number;
  readonly timeoutDurationMs?: number;
  /** Intended only for explicit local development. */
  readonly allowInsecureHttp?: boolean;
}

export interface AccessTokenValidatorConfiguration {
  readonly issuer: string;
  /** Each entry is an accepted exact, singleton `aud` claim. */
  readonly audiences: readonly string[];
  readonly algorithms: readonly string[];
  readonly jwks?: RemoteJwksConfiguration;
  /** Test, offline, KMS, and pinned-key seam. Mutually exclusive with `jwks`. */
  readonly keyResolver?: AccessTokenKeyResolver;
  readonly acceptedTypes?: readonly string[];
  readonly clock?: { now(): Date };
  readonly clockToleranceSeconds?: number;
  readonly maxTokenAgeSeconds?: number;
  readonly maximumTokenLength?: number;
}

export interface AccessTokenValidator {
  validate(token: string): Promise<AccessTokenPrincipal>;
  validateBearer(
    authorizationHeader: string | undefined,
  ): Promise<AccessTokenPrincipal>;
}

interface NormalizedConfiguration {
  readonly issuer: string;
  readonly audiences: readonly string[];
  readonly algorithms: readonly string[];
  readonly acceptedTypes: ReadonlySet<string>;
  readonly keyResolver: AccessTokenKeyResolver;
  readonly clock?: { now(): Date };
  readonly clockToleranceSeconds: number;
  readonly maxTokenAgeSeconds?: number;
  readonly maximumTokenLength: number;
}

const ASYMMETRIC_ALGORITHM =
  /^(?:RS(?:256|384|512)|PS(?:256|384|512)|ES(?:256|384|512)|EdDSA)$/u;
const SCOPE_TOKEN = /^[\x21\x23-\x5b\x5d-\x7e]+$/u;

function invalid(
  code: TokenValidationErrorCode = "invalid_access_token",
): TokenValidationError {
  const messages: Record<TokenValidationErrorCode, string> = {
    missing_bearer_token: "A bearer access token is required",
    invalid_bearer_token: "The bearer authorization value is malformed",
    invalid_access_token: "The access token is invalid",
    wrong_audience: "The access token is not intended for this resource",
    insufficient_scope: "The access token lacks a required scope",
  };
  return new TokenValidationError(code, messages[code]);
}

export function extractBearerToken(
  authorizationHeader: string | undefined,
): string {
  if (authorizationHeader === undefined || authorizationHeader === "")
    throw invalid("missing_bearer_token");
  const match = /^Bearer ([^\s,]+)$/iu.exec(authorizationHeader);
  if (match?.[1] === undefined) throw invalid("invalid_bearer_token");
  return match[1];
}

function nonEmptyUnique(
  values: readonly string[],
  name: string,
): readonly string[] {
  if (
    values.length === 0 ||
    values.some((value) => value === "" || value.trim() !== value)
  ) {
    throw new TypeError(`${name} must contain non-empty exact values`);
  }
  if (new Set(values).size !== values.length)
    throw new TypeError(`${name} must not contain duplicates`);
  return Object.freeze([...values]);
}

function positiveInteger(
  value: number | undefined,
  fallback: number,
  name: string,
): number {
  const normalized = value ?? fallback;
  if (!Number.isSafeInteger(normalized) || normalized <= 0)
    throw new TypeError(`${name} must be a positive integer`);
  return normalized;
}

function nonNegativeNumber(
  value: number | undefined,
  fallback: number,
  name: string,
): number {
  const normalized = value ?? fallback;
  if (!Number.isFinite(normalized) || normalized < 0)
    throw new TypeError(`${name} must be a non-negative number`);
  return normalized;
}

function remoteResolver(
  configuration: RemoteJwksConfiguration,
): AccessTokenKeyResolver {
  const uri =
    configuration.uri instanceof URL
      ? new URL(configuration.uri.href)
      : new URL(configuration.uri);
  if (uri.username !== "" || uri.password !== "" || uri.hash !== "") {
    throw new TypeError("JWKS URI must not contain credentials or a fragment");
  }
  if (
    uri.protocol !== "https:" &&
    !(configuration.allowInsecureHttp === true && uri.protocol === "http:")
  ) {
    throw new TypeError("JWKS URI must use HTTPS");
  }
  return createRemoteJWKSet(uri, {
    cacheMaxAge: positiveInteger(
      configuration.cacheMaxAgeMs,
      10 * 60_000,
      "JWKS cacheMaxAgeMs",
    ),
    cooldownDuration: positiveInteger(
      configuration.cooldownDurationMs,
      30_000,
      "JWKS cooldownDurationMs",
    ),
    timeoutDuration: positiveInteger(
      configuration.timeoutDurationMs,
      5_000,
      "JWKS timeoutDurationMs",
    ),
  });
}

function normalize(
  configuration: AccessTokenValidatorConfiguration,
): NormalizedConfiguration {
  if (
    configuration.issuer === "" ||
    configuration.issuer.trim() !== configuration.issuer
  ) {
    throw new TypeError("issuer must be a non-empty exact value");
  }
  if (
    (configuration.jwks === undefined) ===
    (configuration.keyResolver === undefined)
  ) {
    throw new TypeError("configure exactly one of jwks or keyResolver");
  }
  const audiences = nonEmptyUnique(configuration.audiences, "audiences");
  const algorithms = nonEmptyUnique(configuration.algorithms, "algorithms");
  if (algorithms.some((algorithm) => !ASYMMETRIC_ALGORITHM.test(algorithm))) {
    throw new TypeError(
      "algorithms must contain only explicitly supported asymmetric signing algorithms",
    );
  }
  const acceptedTypes = nonEmptyUnique(
    configuration.acceptedTypes ?? ["at+jwt", "application/at+jwt"],
    "acceptedTypes",
  ).map((value) => value.toLowerCase());
  if (
    acceptedTypes.some(
      (value) => !/(?:^|[+/.])(?:at|access)(?:[+/.]|$)/u.test(value),
    )
  ) {
    throw new TypeError(
      "acceptedTypes must identify an access-token media type",
    );
  }
  return {
    issuer: configuration.issuer,
    audiences,
    algorithms,
    acceptedTypes: new Set(acceptedTypes),
    keyResolver: reportingUnavailability(
      configuration.keyResolver ??
        remoteResolver(configuration.jwks as RemoteJwksConfiguration),
    ),
    ...(configuration.clock === undefined
      ? {}
      : { clock: configuration.clock }),
    clockToleranceSeconds: nonNegativeNumber(
      configuration.clockToleranceSeconds,
      0,
      "clockToleranceSeconds",
    ),
    ...(configuration.maxTokenAgeSeconds === undefined
      ? {}
      : {
          maxTokenAgeSeconds: positiveInteger(
            configuration.maxTokenAgeSeconds,
            1,
            "maxTokenAgeSeconds",
          ),
        }),
    maximumTokenLength: positiveInteger(
      configuration.maximumTokenLength,
      16 * 1024,
      "maximumTokenLength",
    ),
  };
}

function exactAudience(
  audience: string | readonly string[] | undefined,
  accepted: readonly string[],
): string {
  if (
    typeof audience !== "string" ||
    audience === "" ||
    !accepted.includes(audience)
  ) {
    throw invalid("wrong_audience");
  }
  return audience;
}

function stringClaim(value: unknown): string {
  if (typeof value !== "string" || value === "") throw invalid();
  return value;
}

function numericDate(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0)
    throw invalid();
  return value;
}

function scopes(value: unknown): readonly string[] {
  if (typeof value !== "string") throw invalid();
  if (value === "") return Object.freeze([]);
  const items = value.split(" ");
  if (
    items.some((item) => !SCOPE_TOKEN.test(item)) ||
    new Set(items).size !== items.length
  )
    throw invalid();
  return Object.freeze(items);
}

/**
 * RFC 9396 section 9: what each object means is up to the resource server. An
 * array that is not one of typed objects cannot be enforced, so it is refused.
 */
function authorizationDetails(value: unknown): readonly AuthorizationDetail[] {
  if (
    !Array.isArray(value) ||
    value.some(
      (detail: unknown) =>
        typeof detail !== "object" ||
        detail === null ||
        Array.isArray(detail) ||
        typeof (detail as Record<string, unknown>)["type"] !== "string" ||
        (detail as Record<string, unknown>)["type"] === "",
    )
  )
    throw invalid();
  return deepFreeze(structuredClone(value) as AuthorizationDetail[]);
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null) {
    for (const entry of Object.values(value)) deepFreeze(entry);
    Object.freeze(value);
  }
  return value;
}

/** Separates failures of the key source from tokens that name no usable key. */
function reportingUnavailability(
  resolver: AccessTokenKeyResolver,
): AccessTokenKeyResolver {
  return async (protectedHeader, token) => {
    try {
      return await resolver(protectedHeader, token);
    } catch (error) {
      if (
        error instanceof errors.JWKSNoMatchingKey ||
        error instanceof errors.JWKSMultipleMatchingKeys ||
        error instanceof errors.JOSENotSupported
      )
        throw error;
      throw new KeySourceUnavailableError({ cause: error });
    }
  };
}

function principalFromClaims(
  payload: Record<string, unknown>,
  protectedHeader: Record<string, unknown>,
  configuration: NormalizedConfiguration,
  currentDate: Date,
): AccessTokenPrincipal {
  const typ = protectedHeader["typ"];
  if (
    typeof typ !== "string" ||
    !configuration.acceptedTypes.has(typ.toLowerCase())
  )
    throw invalid();
  const tokenUse = payload["token_use"];
  if (tokenUse !== undefined && tokenUse !== "access") throw invalid();
  const issuedAt = numericDate(payload["iat"]);
  const expiresAt = numericDate(payload["exp"]);
  if (expiresAt <= issuedAt) throw invalid();
  if (
    issuedAt >
    currentDate.getTime() / 1_000 + configuration.clockToleranceSeconds
  )
    throw invalid();
  const clientId = stringClaim(payload["client_id"]);
  if (payload["azp"] !== undefined && payload["azp"] !== clientId)
    throw invalid();
  return Object.freeze({
    subject: stringClaim(payload["sub"]),
    clientId,
    audience: exactAudience(
      payload["aud"] as string | readonly string[] | undefined,
      configuration.audiences,
    ),
    scopes: scopes(payload["scope"]),
    tokenId: stringClaim(payload["jti"]),
    issuedAt,
    expiresAt,
    ...(typeof payload["auth_ver"] === "number" &&
    Number.isSafeInteger(payload["auth_ver"])
      ? { authenticationVersion: payload["auth_ver"] }
      : {}),
    ...(payload["authorization_details"] === undefined
      ? {}
      : {
          authorizationDetails: authorizationDetails(
            payload["authorization_details"],
          ),
        }),
  });
}

export function createAccessTokenValidator(
  input: AccessTokenValidatorConfiguration,
): AccessTokenValidator {
  const configuration = normalize(input);
  const validate = async (token: string): Promise<AccessTokenPrincipal> => {
    if (
      token === "" ||
      token.length > configuration.maximumTokenLength ||
      /\s/u.test(token)
    )
      throw invalid();
    try {
      const currentDate = configuration.clock?.now() ?? new Date();
      if (!Number.isFinite(currentDate.getTime())) throw invalid();
      const result = await jwtVerify(token, configuration.keyResolver, {
        issuer: configuration.issuer,
        algorithms: [...configuration.algorithms],
        requiredClaims: [
          "sub",
          "client_id",
          "aud",
          "scope",
          "iat",
          "exp",
          "jti",
        ],
        clockTolerance: configuration.clockToleranceSeconds,
        currentDate,
        ...(configuration.maxTokenAgeSeconds === undefined
          ? {}
          : { maxTokenAge: configuration.maxTokenAgeSeconds }),
      });
      return principalFromClaims(
        result.payload as Record<string, unknown>,
        result.protectedHeader as Record<string, unknown>,
        configuration,
        currentDate,
      );
    } catch (error) {
      if (
        error instanceof TokenValidationError ||
        error instanceof KeySourceUnavailableError
      )
        throw error;
      // JOSE diagnostics and the untrusted compact token are intentionally not retained.
      throw invalid();
    }
  };
  return Object.freeze({
    validate,
    validateBearer: async (authorizationHeader: string | undefined) =>
      validate(extractBearerToken(authorizationHeader)),
  });
}
