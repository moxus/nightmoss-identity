import assert from "node:assert/strict";
import test from "node:test";
import { RequestQuota } from "@nightmoss-identity/http-kit";
import { InMemoryIdentityDatabaseAdapter } from "@nightmoss-identity/identity-core/testing";
import {
  createIdentityService,
  createServiceAccountService,
  createIdentityUserLifecycleService,
} from "@nightmoss-identity/identity-services";
import {
  TokenValidationError,
  type AccessTokenPrincipal,
  type AccessTokenValidator,
} from "@nightmoss-identity/token-validation";
import Fastify from "fastify";
import { registerIdentityManagementApi } from "./identity-management-api.js";

const passwordHashing = {
  memoryKiB: 8192,
  passes: 2,
  parallelism: 2,
  tagLength: 16,
  saltLength: 16,
} as const;

test("enforces bearer scope plus current administrator assignment and protects one-time secrets", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  let sequence = 0;
  const common = {
    passwordHashing,
    now: () => new Date("2026-01-01T00:00:00.000Z"),
    randomId: () => `identity_api_${++sequence}`,
    randomBytes: (size: number) => Buffer.alloc(size, sequence + 1),
  };
  const authentication = createIdentityService(database, common);
  const administrator = await authentication.bootstrapAdministrator({
    login: "admin@example.test",
    displayName: "Administrator",
    password: "Correct-Horse_2026!",
  });
  const users = createIdentityUserLifecycleService(database, common);
  const serviceAccounts = createServiceAccountService(database, {
    resources: {
      mcp: {
        resource: "https://app.example/mcp",
        scopes: ["app:read", "app:write"],
      },
    },
    now: common.now,
    randomId: common.randomId,
    randomBytes: common.randomBytes,
  });
  const tokens = validator({
    "admin-read": principal(administrator.subject, ["identity:users:read"]),
    "admin-write": principal(administrator.subject, [
      "identity:users:read",
      "identity:users:write",
    ]),
    "unlisted-client": { ...principal(administrator.subject, ["identity:users:read"]), clientId: "other-app" },
    "wrong-audience": new TokenValidationError(
      "wrong_audience",
      "Wrong audience",
    ),
  });
  const app = Fastify({ logger: false });
  await registerIdentityManagementApi(app, {
    users,
    serviceAccounts,
    accessTokens: tokens,
    allowedClientIds: ["test-client"],
    redemptionQuota: new RequestQuota(2),
  });

  const unauthenticated = await app.inject({
    method: "GET",
    url: "/identity/v1/users",
    headers: { cookie: "identity_session=ambient" },
  });
  assert.equal(unauthenticated.statusCode, 401);
  assert.equal(unauthenticated.headers["cache-control"], "no-store");

  const unlisted = await app.inject({
    method: "GET", url: "/identity/v1/users", headers: { authorization: "Bearer unlisted-client" },
  });
  assert.equal(unlisted.statusCode, 403);
  const wrongAudience = await app.inject({
    method: "GET",
    url: "/identity/v1/users",
    headers: { authorization: "Bearer wrong-audience" },
  });
  assert.equal(wrongAudience.statusCode, 403);

  const invalidSchema = await app.inject({
    method: "POST",
    url: "/identity/v1/users",
    headers: { authorization: "Bearer admin-write" },
    payload: {
      login: "user@example.test",
      displayName: "User",
      password: "must-not-be-accepted",
    },
  });
  assert.equal(invalidSchema.statusCode, 400);

  const serviceAccount = await app.inject({
    method: "POST",
    url: "/identity/v1/service-accounts",
    headers: { authorization: "Bearer admin-write" },
    payload: { displayName: "Automation" },
  });
  assert.equal(serviceAccount.statusCode, 201, serviceAccount.body);
  const serviceAccountId = serviceAccount.json().id;
  const confidentialClient = await app.inject({
    method: "POST",
    url: `/identity/v1/service-accounts/${serviceAccountId}/clients`,
    headers: { authorization: "Bearer admin-write" },
    payload: {
      clientName: "Automation client",
      resource: "mcp",
      scopes: ["app:read"],
    },
  });
  assert.equal(confidentialClient.statusCode, 201, confidentialClient.body);
  const client = confidentialClient.json();
  assert.equal(client.serviceAccountId, serviceAccountId);
  assert.ok(client.clientSecret.length >= 64);
  const clientList = await app.inject({
    method: "GET",
    url: `/identity/v1/service-accounts/${serviceAccountId}/clients`,
    headers: { authorization: "Bearer admin-read" },
  });
  assert.equal(clientList.statusCode, 200, clientList.body);
  assert.equal(clientList.json().items[0].clientId, client.clientId);
  assert.equal(clientList.body.includes(client.clientSecret), false);
  const audit = await app.inject({
    method: "GET",
    url: "/identity/v1/audit?limit=50",
    headers: { authorization: "Bearer admin-read" },
  });
  assert.equal(audit.statusCode, 200, audit.body);
  assert.deepEqual(
    audit
      .json<{ items: { type: string }[] }>()
      .items.map((event) => event.type)
      .slice(-2),
    [
      "identity.service-account.created",
      "identity.confidential-client.created",
    ],
  );
  assert.equal(audit.body.includes(client.clientSecret), false);

  const latest = await app.inject({
    method: "GET",
    url: "/identity/v1/audit?limit=1&order=desc",
    headers: { authorization: "Bearer admin-read" },
  });
  assert.equal(latest.statusCode, 200, latest.body);
  assert.equal(latest.json().items[0].type, "identity.confidential-client.created");
  const cursor = latest.json().nextCursor;
  assert.ok(cursor);
  const earlier = await app.inject({
    method: "GET",
    url: `/identity/v1/audit?limit=1&order=desc&after=${encodeURIComponent(cursor)}`,
    headers: { authorization: "Bearer admin-read" },
  });
  assert.equal(earlier.statusCode, 200, earlier.body);
  assert.equal(earlier.json().items[0].type, "identity.service-account.created");

  const created = await app.inject({
    method: "POST",
    url: "/identity/v1/users",
    headers: { authorization: "Bearer admin-write" },
    payload: { login: "user@example.test", displayName: "User" },
  });
  assert.equal(created.statusCode, 201, created.body);
  const issued = created.json<{
    credential: string;
    user: { id: string; version: number; status: string };
  }>();
  assert.equal(issued.user.status, "pending-setup");
  assert.ok(issued.credential.length >= 40);

  const scopeOnlySubject = validator({
    "user-write": principal(issued.user.id, ["identity:users:write"]),
  });
  const scopeOnlyApp = Fastify({ logger: false });
  await registerIdentityManagementApi(scopeOnlyApp, {
    users,
    accessTokens: scopeOnlySubject,
  });
  const scopeOnly = await scopeOnlyApp.inject({
    method: "POST",
    url: "/identity/v1/users",
    headers: { authorization: "Bearer user-write" },
    payload: { login: "forbidden@example.test", displayName: "Forbidden" },
  });
  assert.equal(scopeOnly.statusCode, 403);
  await scopeOnlyApp.close();

  const listed = await app.inject({
    method: "GET",
    url: "/identity/v1/users?limit=10",
    headers: { authorization: "Bearer admin-read" },
  });
  assert.equal(listed.statusCode, 200, listed.body);
  assert.equal(listed.body.includes(issued.credential), false);
  assert.equal(listed.body.includes("idHash"), false);

  const missingPrecondition = await app.inject({
    method: "PATCH",
    url: `/identity/v1/users/${issued.user.id}`,
    headers: { authorization: "Bearer admin-write" },
    payload: { displayName: "Changed" },
  });
  assert.equal(missingPrecondition.statusCode, 400);

  const patched = await app.inject({
    method: "PATCH",
    url: `/identity/v1/users/${issued.user.id}`,
    headers: {
      authorization: "Bearer admin-write",
      "if-match": `"${issued.user.version}"`,
    },
    payload: { displayName: "Changed" },
  });
  assert.equal(patched.statusCode, 200, patched.body);

  const setupPage = await app.inject({
    method: "GET",
    url: "/identity/setup",
  });
  assert.equal(setupPage.statusCode, 200, setupPage.body);
  assert.match(setupPage.body, /Set up your account/u);
  assert.equal(setupPage.headers["referrer-policy"], "same-origin");

  const redeemed = await app.inject({
    method: "POST",
    url: "/identity/setup",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams({
      credential: issued.credential,
      password: "Aa1!xxxxxxxx",
      confirmation: "Aa1!xxxxxxxx",
    }).toString(),
  });
  assert.equal(redeemed.statusCode, 200, redeemed.body);
  assert.match(redeemed.body, /Account ready/u);
  assert.equal(redeemed.body.includes(issued.credential), false);
  assert.equal(redeemed.headers["cache-control"], "no-store");
  const reused = await app.inject({
    method: "POST",
    url: "/identity/v1/credentials/redeem",
    payload: {
      credential: issued.credential,
      password: "Aa1!xxxxxxxx",
    },
  });
  assert.equal(reused.statusCode, 400);
  const rateLimited = await app.inject({
    method: "POST",
    url: "/identity/v1/credentials/redeem",
    payload: {
      credential: issued.credential,
      password: "Aa1!xxxxxxxx",
    },
  });
  assert.equal(rateLimited.statusCode, 429);
  assert.equal(rateLimited.body.includes(issued.credential), false);

  await app.close();
  await database.close();
});

function principal(
  subject: string,
  scopes: readonly string[],
): AccessTokenPrincipal {
  return {
    subject,
    clientId: "test-client",
    audience: "identity-management",
    scopes,
    tokenId: `token-${subject}`,
    issuedAt: 1,
    expiresAt: 2,
  };
}

function validator(
  values: Readonly<
    Record<string, AccessTokenPrincipal | TokenValidationError>
  >,
): AccessTokenValidator {
  const validate = async (token: string) => {
    const value = values[token];
    if (value instanceof TokenValidationError) throw value;
    if (value === undefined)
      throw new TokenValidationError(
        "invalid_access_token",
        "Invalid access token",
      );
    return value;
  };
  return {
    validate,
    async validateBearer(header) {
      if (header === undefined)
        throw new TokenValidationError(
          "missing_bearer_token",
          "Bearer token required",
        );
      const matched = /^Bearer (.+)$/u.exec(header);
      if (matched?.[1] === undefined)
        throw new TokenValidationError(
          "invalid_bearer_token",
          "Malformed bearer token",
        );
      return validate(matched[1]);
    },
  };
}

test("the redemption limit answers the setup form and keeps its memory bounded", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  const app = Fastify({ logger: false });
  await registerIdentityManagementApi(app, {
    users: createIdentityUserLifecycleService(database),
    accessTokens: validator({}),
    // One attempt per address, two addresses at a time.
    redemptionQuota: new RequestQuota(1, 2),
  });
  const submit = (remoteAddress: string) =>
    app.inject({
      method: "POST",
      url: "/identity/setup",
      remoteAddress,
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: "credential=unknown&password=Aa1!xxxxxxxx&confirmation=Aa1!xxxxxxxx",
    });
  assert.equal((await submit("10.0.0.1")).statusCode, 400);
  const repeated = await submit("10.0.0.1");
  assert.equal(repeated.statusCode, 429);
  assert.match(repeated.body, /Request limit exceeded/u);
  assert.equal((await submit("10.0.0.2")).statusCode, 400);
  assert.equal((await submit("10.0.0.3")).statusCode, 429);
  await app.close();
  await database.close();
});
