import assert from "node:assert/strict";
import test, { before } from "node:test";
import { once } from "node:events";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import {
  createLocalJWKSet,
  exportJWK,
  generateKeyPair,
  SignJWT,
  type JWTPayload,
} from "jose";
import {
  KeySourceUnavailableError,
  TokenValidationError,
  createAccessTokenValidator,
  extractBearerToken,
  hasExactAudience,
  hasRequiredScopes,
  requireExactAudience,
  requireScopes,
  type AccessTokenPrincipal,
  type AccessTokenValidatorConfiguration,
} from "../src/index.js";

const NOW = new Date("2026-01-02T00:00:00.000Z");
const NOW_SECONDS = Math.floor(NOW.getTime() / 1_000);
type GeneratedPrivateKey = Awaited<
  ReturnType<typeof generateKeyPair>
>["privateKey"];
type GeneratedPublicKey = Awaited<
  ReturnType<typeof generateKeyPair>
>["publicKey"];
let privateKey: GeneratedPrivateKey;
let publicKey: GeneratedPublicKey;
let otherPrivateKey: GeneratedPrivateKey;

before(async () => {
  ({ privateKey, publicKey } = await generateKeyPair("RS256"));
  ({ privateKey: otherPrivateKey } = await generateKeyPair("RS256"));
});

interface TokenOverrides {
  readonly headerType?: string | null;
  readonly issuer?: string;
  readonly audience?: string | readonly string[];
  readonly subject?: string;
  readonly issuedAt?: number;
  readonly expiresAt?: number;
  readonly tokenId?: string;
  readonly clientId?: string | null;
  readonly scope?: string | null;
  readonly tokenUse?: string;
  readonly authorizedParty?: string;
  readonly notBefore?: number;
  readonly authorizationDetails?: unknown;
  readonly key?: GeneratedPrivateKey;
}

async function sign(overrides: TokenOverrides = {}): Promise<string> {
  const audience = overrides.audience ?? "app-management";
  const mutableAudience: string | string[] =
    typeof audience === "string" ? audience : [...audience];
  const payload: JWTPayload = {
    ...(overrides.clientId === null
      ? {}
      : { client_id: overrides.clientId ?? "client-browser" }),
    ...(overrides.scope === null
      ? {}
      : { scope: overrides.scope ?? "app:read app:write" }),
    ...(overrides.tokenUse === undefined
      ? {}
      : { token_use: overrides.tokenUse }),
    ...(overrides.authorizedParty === undefined
      ? {}
      : { azp: overrides.authorizedParty }),
    ...(overrides.authorizationDetails === undefined
      ? {}
      : { authorization_details: overrides.authorizationDetails }),
  };
  let signer = new SignJWT(payload)
    .setProtectedHeader({
      alg: "RS256",
      kid: "key-1",
      ...(overrides.headerType === null
        ? {}
        : { typ: overrides.headerType ?? "at+jwt" }),
    })
    .setIssuer(overrides.issuer ?? "https://identity.example.test")
    .setAudience(mutableAudience)
    .setSubject(overrides.subject ?? "usr_123")
    .setIssuedAt(overrides.issuedAt ?? NOW_SECONDS)
    .setExpirationTime(overrides.expiresAt ?? NOW_SECONDS + 300)
    .setJti(overrides.tokenId ?? "token-123");
  if (overrides.notBefore !== undefined)
    signer = signer.setNotBefore(overrides.notBefore);
  return signer.sign(overrides.key ?? privateKey);
}

function configuration(
  overrides: Partial<AccessTokenValidatorConfiguration> = {},
): AccessTokenValidatorConfiguration {
  return {
    issuer: "https://identity.example.test",
    audiences: ["app-management"],
    algorithms: ["RS256"],
    keyResolver: async () => publicKey,
    clock: { now: () => NOW },
    ...overrides,
  };
}

async function expectCode(
  operation: Promise<unknown>,
  code: TokenValidationError["code"],
): Promise<TokenValidationError> {
  try {
    await operation;
  } catch (error) {
    assert.ok(error instanceof TokenValidationError);
    assert.equal(error.code, code);
    return error;
  }
  assert.fail("expected token validation to fail");
}

test("validates a strict access token into a neutral frozen principal", async () => {
  let resolverCalls = 0;
  const validator = createAccessTokenValidator(
    configuration({
      keyResolver: async () => {
        resolverCalls += 1;
        return publicKey;
      },
    }),
  );
  const principal = await validator.validate(await sign());
  assert.deepEqual(principal, {
    subject: "usr_123",
    clientId: "client-browser",
    audience: "app-management",
    scopes: ["app:read", "app:write"],
    tokenId: "token-123",
    issuedAt: NOW_SECONDS,
    expiresAt: NOW_SECONDS + 300,
  });
  assert.equal(Object.isFrozen(principal), true);
  assert.equal(Object.isFrozen(principal.scopes), true);
  assert.equal(resolverCalls, 1);
});

test("accepts one of the configured exact audiences but rejects arrays and foreign resources", async () => {
  const validator = createAccessTokenValidator(
    configuration({ audiences: ["app-management", "app-mcp"] }),
  );
  assert.equal(
    (await validator.validate(await sign({ audience: "app-mcp" }))).audience,
    "app-mcp",
  );
  await expectCode(
    validator.validate(
      await sign({ audience: ["app-management", "another-resource"] }),
    ),
    "wrong_audience",
  );
  await expectCode(
    validator.validate(await sign({ audience: "another-resource" })),
    "wrong_audience",
  );
});

test("isolates Identity Management, App Management and Management MCP audiences", async () => {
  const audiences = ["identity-management", "app-management", "app-mcp"] as const;
  for (const expected of audiences) {
    const validator = createAccessTokenValidator(
      configuration({ audiences: [expected] }),
    );
    assert.equal(
      (await validator.validate(await sign({ audience: expected }))).audience,
      expected,
    );
    for (const foreign of audiences.filter((value) => value !== expected))
      await expectCode(
        validator.validate(await sign({ audience: foreign })),
        "wrong_audience",
      );
  }
});

test("enforces signature, exact issuer, time window, and maximum token age", async () => {
  const validator = createAccessTokenValidator(configuration());
  await expectCode(
    validator.validate(await sign({ key: otherPrivateKey })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(await sign({ issuer: "https://other.example.test" })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(await sign({ expiresAt: NOW_SECONDS - 1 })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(await sign({ notBefore: NOW_SECONDS + 60 })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(
      await sign({ issuedAt: NOW_SECONDS + 60, expiresAt: NOW_SECONDS + 120 }),
    ),
    "invalid_access_token",
  );

  const ageBound = createAccessTokenValidator(
    configuration({ maxTokenAgeSeconds: 30 }),
  );
  await expectCode(
    ageBound.validate(
      await sign({ issuedAt: NOW_SECONDS - 60, expiresAt: NOW_SECONDS + 60 }),
    ),
    "invalid_access_token",
  );
});

test("requires an access-token type and rejects token-use confusion", async () => {
  const validator = createAccessTokenValidator(configuration());
  await expectCode(
    validator.validate(await sign({ headerType: null })),
    "invalid_access_token",
  );
  await validator.validate(await sign({ headerType: "application/at+jwt" }));
  await expectCode(
    validator.validate(await sign({ headerType: "JWT" })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(await sign({ headerType: "id+jwt" })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(await sign({ tokenUse: "id" })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(await sign({ authorizedParty: "different-client" })),
    "invalid_access_token",
  );
  assert.equal(
    (
      await validator.validate(
        await sign({ headerType: "AT+JWT", tokenUse: "access" }),
      )
    ).subject,
    "usr_123",
  );
});

test("passes authorization details on unchanged and refuses malformed ones", async () => {
  const validator = createAccessTokenValidator(configuration());
  const details = [
    {
      type: "https://api.example.test/authorization/folder",
      locations: ["https://api.example.test/mcp"],
      identifier: "folder-1",
      actions: ["read"],
    },
  ];
  const principal = await validator.validate(
    await sign({ authorizationDetails: details }),
  );
  assert.deepEqual(principal.authorizationDetails, details);
  assert.equal(Object.isFrozen(principal.authorizationDetails?.[0]), true);
  assert.equal(
    "authorizationDetails" in (await validator.validate(await sign())),
    false,
  );
  for (const malformed of ["all", {}, null, [null], ["x"], [[]], [{}], [{ type: "" }], [{ type: 1 }]])
    await expectCode(
      validator.validate(await sign({ authorizationDetails: malformed })),
      "invalid_access_token",
    );
});

test("requires all access-token identity claims and strict OAuth scopes", async () => {
  const validator = createAccessTokenValidator(configuration());
  await expectCode(
    validator.validate(await sign({ clientId: null })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(await sign({ scope: null })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(await sign({ scope: "app:read  app:write" })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(await sign({ scope: "app:read app:read" })),
    "invalid_access_token",
  );
  await expectCode(
    validator.validate(
      await sign({ issuedAt: NOW_SECONDS + 10, expiresAt: NOW_SECONDS + 5 }),
    ),
    "invalid_access_token",
  );
  assert.deepEqual(
    (await validator.validate(await sign({ scope: "" }))).scopes,
    [],
  );
});

test("strictly parses bearer authorization without echoing token material", async () => {
  const token = await sign();
  assert.equal(extractBearerToken(`Bearer ${token}`), token);
  assert.equal(extractBearerToken(`bearer ${token}`), token);
  assert.throws(
    () => extractBearerToken(undefined),
    (error: unknown) =>
      error instanceof TokenValidationError &&
      error.code === "missing_bearer_token",
  );
  for (const value of [
    "Basic abc",
    "Bearer",
    "Bearer  abc",
    "Bearer abc def",
    "Bearer abc,def",
  ]) {
    assert.throws(() => extractBearerToken(value), TokenValidationError);
  }
  const validator = createAccessTokenValidator(configuration());
  assert.equal(
    (await validator.validateBearer(`Bearer ${token}`)).subject,
    "usr_123",
  );
  const secret = "secret-token-material";
  const error = await expectCode(
    validator.validate(secret),
    "invalid_access_token",
  );
  assert.equal(error.message.includes(secret), false);
  assert.equal(error.cause, undefined);
});

test("tells an unavailable key server from an invalid token", async () => {
  const jwk = { ...(await exportJWK(publicKey)), kid: "key-1", alg: "RS256" };
  let reply = { status: 503, body: "maintenance" };
  const server = createServer((_request, response) => {
    response.writeHead(reply.status).end(reply.body);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const uri = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks`;
  const validator = () =>
    createAccessTokenValidator({
      issuer: "https://identity.example.test",
      audiences: ["app-management"],
      algorithms: ["RS256"],
      jwks: { uri, allowInsecureHttp: true },
      clock: { now: () => NOW },
    });
  const unavailable = async (token: string): Promise<void> => {
    await assert.rejects(
      validator().validate(token),
      (error: unknown) =>
        error instanceof KeySourceUnavailableError &&
        !(error instanceof TokenValidationError) &&
        error.cause instanceof Error &&
        !error.message.includes(token),
    );
  };
  const token = await sign();
  try {
    await unavailable(token);
    reply = { status: 200, body: "<html>" };
    await unavailable(token);
    reply = { status: 200, body: '{"keys":"none"}' };
    await unavailable(token);
    reply = { status: 200, body: JSON.stringify({ keys: [jwk] }) };
    assert.equal((await validator().validate(token)).subject, "usr_123");
    await expectCode(
      validator().validate(await sign({ key: otherPrivateKey })),
      "invalid_access_token",
    );
    // The key server answered, but does not know the key the token names.
    reply = { status: 200, body: '{"keys":[]}' };
    await expectCode(validator().validate(token), "invalid_access_token");
  } finally {
    server.closeAllConnections();
    server.close();
  }
  await unavailable(token);
});

test("an unknown key in a local key set stays an invalid token", async () => {
  const validator = createAccessTokenValidator(
    configuration({ keyResolver: createLocalJWKSet({ keys: [] }) }),
  );
  await expectCode(validator.validate(await sign()), "invalid_access_token");
});

test("provides exact-audience and required-scope authorization helpers", () => {
  const principal: AccessTokenPrincipal = {
    subject: "subject",
    clientId: "client",
    audience: "app-management",
    scopes: ["app:read", "app:write"],
    tokenId: "token",
    issuedAt: 1,
    expiresAt: 2,
  };
  assert.equal(hasExactAudience(principal, "app-management"), true);
  assert.equal(hasRequiredScopes(principal, ["app:read", "app:write"]), true);
  assert.equal(hasRequiredScopes(principal, []), true);
  requireExactAudience(principal, "app-management");
  requireScopes(principal, ["app:read"]);
  assert.throws(
    () => requireExactAudience(principal, "app-mcp"),
    (error: unknown) =>
      error instanceof TokenValidationError && error.code === "wrong_audience",
  );
  assert.throws(
    () => requireScopes(principal, ["app:admin"]),
    (error: unknown) =>
      error instanceof TokenValidationError &&
      error.code === "insufficient_scope",
  );
});

test("rejects unsafe verifier configuration and accepts explicit remote-JWKS cache configuration", () => {
  assert.throws(
    () => createAccessTokenValidator(configuration({ algorithms: ["HS256"] })),
    /asymmetric/u,
  );
  assert.throws(
    () => createAccessTokenValidator(configuration({ acceptedTypes: ["JWT"] })),
    /access-token/u,
  );
  assert.throws(
    () => createAccessTokenValidator(configuration({ audiences: [] })),
    /audiences/u,
  );
  assert.throws(
    () =>
      createAccessTokenValidator(
        configuration({ jwks: { uri: "https://keys.example.test/jwks" } }),
      ),
    /exactly one/u,
  );
  assert.throws(
    () =>
      createAccessTokenValidator({
        issuer: "issuer",
        audiences: ["audience"],
        algorithms: ["RS256"],
        jwks: { uri: "http://keys.example.test/jwks" },
      }),
    /HTTPS/u,
  );
  const remote = createAccessTokenValidator({
    issuer: "https://identity.example.test",
    audiences: ["app-management"],
    algorithms: ["RS256"],
    jwks: {
      uri: "https://identity.example.test/.well-known/jwks.json",
      cacheMaxAgeMs: 60_000,
      cooldownDurationMs: 1_000,
      timeoutDurationMs: 1_000,
    },
    clock: { now: () => NOW },
  });
  assert.equal(typeof remote.validate, "function");
});
