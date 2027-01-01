import assert from "node:assert/strict";
import { createLiveAccountAccessTokenValidator } from "../src/directory.js";
import { test } from "node:test";
import { identityId } from "@nightmoss-identity/identity-core";
import { createLocalJWKSet, type JSONWebKeySet } from "jose";
import {
  createAccessTokenValidator,
  TokenValidationError,
} from "@nightmoss-identity/token-validation";
import {
  ADMIN,
  BOOTSTRAP_TOKEN,
  WEB_SECRET,
  administratorToken,
  assignTestResource,
  bootstrap,
  claims,
  clientCredentials,
  signIn,
  start,
  type Harness,
} from "./support.js";

const ORDERS = "https://orders.example.test/api";

/** What an independent resource server does: fetch the JWKS, verify locally. */
const ordersValidator = async (harness: Harness) => {
  const jwks = await harness.app.inject({ url: `${harness.base}/jwks` });
  assert.equal(jwks.statusCode, 200, jwks.body);
  const keys = jwks.json() as JSONWebKeySet;
  for (const key of keys.keys)
    assert.equal("d" in key, false, "the JWKS must not expose private keys");
  return createAccessTokenValidator({
    issuer: harness.config.issuer,
    audiences: ["orders-api"],
    algorithms: ["RS256"],
    keyResolver: createLocalJWKSet(keys),
  });
};

const createMachineClient = async (
  harness: Harness,
  token: string,
  scopes: readonly string[],
) => {
  const authorization = `Bearer ${token}`;
  const account = await harness.app.inject({
    method: "POST",
    url: `${harness.base}/v1/service-accounts`,
    headers: { authorization },
    payload: { displayName: "Nightly importer" },
  });
  assert.equal(account.statusCode, 201, account.body);
  const accountId = (account.json() as { id: string }).id;
  const client = await harness.app.inject({
    method: "POST",
    url: `${harness.base}/v1/service-accounts/${accountId}/clients`,
    headers: { authorization },
    payload: { clientName: "importer", resource: "orders", scopes },
  });
  return { accountId, client, authorization };
};

test("machine-to-machine: a service account gets an audience-bound token", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const admin = await administratorToken(harness);
  const { accountId, client, authorization } = await createMachineClient(
    harness,
    admin,
    ["orders:read", "orders:write"],
  );
  assert.equal(client.statusCode, 201, client.body);
  const credentials = client.json() as {
    clientId: string;
    clientSecret: string;
  };
  assert.match(credentials.clientId, /^svc_client_/u);

  const issued = await clientCredentials(harness, credentials, {
    resource: ORDERS,
    scope: "orders:read",
  });
  assert.equal(issued.statusCode, 200, issued.body);
  const body = issued.json() as Record<string, string>;
  assert.equal(body.token_type, "Bearer");
  assert.equal(body.refresh_token, undefined);

  const validator = await ordersValidator(harness);
  const principal = await validator.validate(String(body.access_token));
  assert.equal(principal.audience, "orders-api");
  assert.equal(principal.subject, accountId);
  assert.equal(principal.clientId, credentials.clientId);
  assert.deepEqual(principal.scopes, ["orders:read"]);

  const live = createLiveAccountAccessTokenValidator(validator, harness.server.identity.service);
  assert.equal((await live.validate(String(body.access_token))).subject, accountId);

  // The token is for the orders API only: the management API refuses it.
  const management = await harness.app.inject({
    url: `${harness.base}/v1/users`,
    headers: { authorization: `Bearer ${body.access_token}` },
  });
  assert.equal(management.statusCode, 403, management.body);

  // A scope the client was not given is refused.
  const escalated = await clientCredentials(harness, credentials, {
    resource: ORDERS,
    scope: "orders:read orders:admin",
  });
  assert.equal(escalated.statusCode, 400, escalated.body);

  // A wrong secret is refused.
  const wrong = await clientCredentials(
    harness,
    { clientId: credentials.clientId, clientSecret: "x".repeat(43) },
    { resource: ORDERS, scope: "orders:read" },
  );
  assert.equal(wrong.statusCode, 401, wrong.body);

  // Rotation invalidates the old secret, revocation ends the client.
  const rotated = await harness.app.inject({
    method: "POST",
    url: `${harness.base}/v1/clients/${credentials.clientId}/rotate-secret`,
    headers: { authorization },
  });
  assert.equal(rotated.statusCode, 201, rotated.body);
  const next = rotated.json() as { clientSecret: string };
  assert.notEqual(next.clientSecret, credentials.clientSecret);
  assert.equal(
    (
      await clientCredentials(harness, credentials, {
        resource: ORDERS,
        scope: "orders:read",
      })
    ).statusCode,
    401,
  );
  const fresh = { clientId: credentials.clientId, clientSecret: next.clientSecret };
  assert.equal(
    (await clientCredentials(harness, fresh, { resource: ORDERS, scope: "orders:read" }))
      .statusCode,
    200,
  );
  const revoked = await harness.app.inject({
    method: "DELETE",
    url: `${harness.base}/v1/clients/${credentials.clientId}/revoke`,
    headers: { authorization },
  });
  assert.equal(revoked.statusCode, 204, revoked.body);
  assert.notEqual(
    (await clientCredentials(harness, fresh, { resource: ORDERS, scope: "orders:read" }))
      .statusCode,
    200,
  );
  const disabled = await harness.app.inject({
    method: "POST", url: `${harness.base}/v1/users/${accountId}/disable`, headers: { authorization },
  });
  assert.equal(disabled.statusCode, 200, disabled.body);
  await assert.rejects(live.validate(String(body.access_token)), TokenValidationError);
});

test("machine-to-machine: scopes outside serviceAccountScopes cannot be assigned", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const admin = await administratorToken(harness);
  const { client } = await createMachineClient(harness, admin, ["orders:admin"]);
  assert.ok(client.statusCode >= 400 && client.statusCode < 500, client.body);
});

test("a confidential web application signs people in with OpenID Connect", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const tokens = await signIn(harness, {
    clientId: "wiki",
    clientSecret: WEB_SECRET,
    redirectUri: "https://wiki.example.test/callback",
    scope: "openid profile email offline_access",
  });
  const identity = claims(String(tokens.id_token));
  assert.equal(identity.iss, harness.config.issuer);
  assert.equal(identity.aud, "wiki");
  assert.equal(identity.email, ADMIN.login);
  assert.equal(identity.email_verified, false);
  assert.equal(identity.name, ADMIN.displayName);
  assert.equal(typeof identity.sub, "string");

  const userinfo = await harness.app.inject({
    url: `${harness.base}/me`,
    headers: { authorization: `Bearer ${tokens.access_token}` },
  });
  assert.equal(userinfo.statusCode, 200, userinfo.body);
  assert.equal((userinfo.json() as { email: string }).email, ADMIN.login);

  // The secret is required: the same exchange without it fails.
  await assert.rejects(
    signIn(harness, {
      clientId: "wiki",
      clientSecret: "not-the-secret-not-the-secret-not-the-secret",
      redirectUri: "https://wiki.example.test/callback",
      scope: "openid",
    }),
  );
});

test("a public client gets a user token for a registered resource", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  await assignTestResource(harness, "orders");
  const tokens = await signIn(harness, {
    clientId: "orders-spa",
    redirectUri: "https://orders.example.test/callback",
    scope: "openid orders:read orders:admin",
    resource: ORDERS,
  });
  const validator = await ordersValidator(harness);
  const principal = await validator.validate(String(tokens.access_token));
  assert.equal(principal.audience, "orders-api");
  assert.deepEqual([...principal.scopes].sort(), ["orders:admin", "orders:read"]);
  assert.equal(typeof principal.authenticationVersion, "number");

  // A token for another audience is rejected by the orders API.
  const admin = await administratorToken(harness);
  await assert.rejects(validator.validate(admin), TokenValidationError);
});

test("self-registration is off unless enabled, and then limited to dynamicClientScopes", async (t) => {
  const closed = await start(t);
  const discovery = await closed.app.inject({
    url: "/.well-known/openid-configuration",
  });
  assert.equal(discovery.statusCode, 200, discovery.body);
  const metadata = discovery.json() as Record<string, unknown>;
  assert.equal(metadata.issuer, closed.config.issuer);
  assert.equal(metadata.registration_endpoint, undefined);
  assert.ok(
    (metadata.grant_types_supported as string[]).includes("client_credentials"),
  );
  const refused = await closed.app.inject({
    method: "POST",
    url: "/reg",
    payload: { redirect_uris: ["https://app.example.test/cb"] },
  });
  assert.ok(refused.statusCode >= 400, refused.body);

  const open = await start(t, {
    environment: { IDENTITY_ALLOW_DYNAMIC_REGISTRATION: "true" },
  });
  await bootstrap(open);
  const registered = await open.app.inject({
    method: "POST",
    url: "/reg",
    payload: {
      client_name: "Agent",
      redirect_uris: ["http://127.0.0.1:41000/callback"],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      application_type: "native",
    },
  });
  assert.equal(registered.statusCode, 201, registered.body);
  const clientId = (registered.json() as { client_id: string }).client_id;
  await assignTestResource(open, "orders");
  const tokens = await signIn(open, {
    clientId,
    redirectUri: "http://127.0.0.1:41000/callback",
    scope: "orders:read orders:write",
    resource: ORDERS,
  });
  assert.deepEqual(claims(String(tokens.access_token)).scope, "orders:read");
});

test("the issuer can live below a path prefix", async (t) => {
  const harness = await start(t, { issuer: "https://example.test/auth" });
  await bootstrap(harness);
  const discovery = await harness.app.inject({
    url: "/auth/.well-known/openid-configuration",
  });
  assert.equal(discovery.statusCode, 200, discovery.body);
  const metadata = discovery.json() as Record<string, string>;
  assert.equal(metadata.token_endpoint, "https://example.test/auth/token");
  assert.equal(
    (await harness.app.inject({ url: "/health/ready" })).statusCode,
    200,
  );
  const admin = await administratorToken(harness);
  const users = await harness.app.inject({
    url: "/auth/v1/users",
    headers: { authorization: `Bearer ${admin}` },
  });
  assert.equal(users.statusCode, 200, users.body);
});

test("bootstrap needs the token and works exactly once", async (t) => {
  const harness = await start(t);
  const denied = await harness.app.inject({
    method: "POST",
    url: "/v1/bootstrap",
    headers: { "x-identity-bootstrap-token": `${BOOTSTRAP_TOKEN}x` },
    payload: ADMIN,
  });
  assert.equal(denied.statusCode, 403, denied.body);
  await bootstrap(harness);
  const again = await harness.app.inject({
    method: "POST",
    url: "/v1/bootstrap",
    headers: { "x-identity-bootstrap-token": BOOTSTRAP_TOKEN },
    payload: { ...ADMIN, login: "second@example.test" },
  });
  assert.equal(again.statusCode, 409, again.body);
});

test("human resource grants gate authorization, code exchange and refresh", async t => {
  const h = await start(t);
  await bootstrap(h);
  const authorization = "Bearer " + await administratorToken(h);
  const id = String(claims(authorization.slice(7)).sub);
  const path = h.base + "/v1/resources/orders/access";
  const assignment = (method: "PUT" | "DELETE") =>
    h.app.inject({ method, url: path + "/" + id, headers: { authorization } });
  const client = { clientId: "orders-spa", redirectUri: "https://orders.example.test/callback",
    scope: "openid orders:read", resource: ORDERS };
  await assert.rejects(signIn(h, client), /access_denied/u);
  assert.equal((await assignment("PUT")).statusCode, 200);
  const tokens = await signIn(h, client);
  assert.ok(tokens.refresh_token);
  assert.equal((await assignment("DELETE")).statusCode, 200);
  for (const includeResource of [true, false]) {
    const response: Awaited<ReturnType<typeof h.app.inject>> = await h.app.inject({
      method: "POST", url: h.base + "/token", headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({ grant_type: "refresh_token", client_id: client.clientId,
        refresh_token: tokens.refresh_token, ...(includeResource ? { resource: ORDERS } : {}) }).toString(),
    });
    assert.equal(response.statusCode, 400, response.body);
    assert.equal(response.json().error, "invalid_grant");
  }
  assert.equal((await (await ordersValidator(h)).validate(String(tokens.access_token))).subject, id);
  assert.equal((await assignment("PUT")).statusCode, 200);
  await assert.rejects(signIn(h, { ...client, beforeExchange: async () => {
    assert.equal((await assignment("DELETE")).statusCode, 200);
  } }), /invalid_grant/u);
  assert.equal((await h.app.inject({ method: "PUT", url: path, headers: { authorization }, payload: { mode: "all-people" } })).statusCode, 200);
  assert.ok((await signIn(h, client)).access_token);
});

test("only built-in administration clients can authorize the management resource", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const request = new URLSearchParams({
    response_type: "code", client_id: "orders-spa", redirect_uri: "https://orders.example.test/callback",
    code_challenge_method: "S256", code_challenge: "a".repeat(43),
    scope: "identity:users:write", resource: harness.config.issuer + "/v1",
  });
  const result = await harness.app.inject({ url: harness.base + "/auth?" + request });
  assert.equal(result.statusCode, 303, result.body);
  assert.equal(new URL(String(result.headers.location)).searchParams.get("error"), "invalid_target");
});

test("credentials and grants survive a new resource URL", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const admin = await administratorToken(harness);
  await assignTestResource(harness, "orders");
  const { client, authorization } = await createMachineClient(harness, admin, ["orders:read"]);
  const credentials = client.json() as { clientId: string; clientSecret: string };
  const person = await signIn(harness, {
    clientId: "orders-spa",
    redirectUri: "https://orders.example.test/callback",
    scope: "openid offline_access orders:read",
    resource: ORDERS,
  });

  const moved = "https://orders.example.test/v2";
  const change = async (values: Record<string, unknown>) => {
    const { items } = (await harness.app.inject({
      url: `${harness.base}/v1/resources`, headers: { authorization },
    })).json() as { items: { name: string; version: number }[] };
    const response = await harness.app.inject({
      method: "PATCH",
      url: `${harness.base}/v1/resources/orders`,
      headers: { authorization },
      payload: { ...values, version: items.find(({ name }) => name === "orders")?.version },
    });
    assert.equal(response.statusCode, 200, response.body);
  };
  await change({ resource: moved });

  const validator = await ordersValidator(harness);
  for (const resource of [ORDERS, moved]) {
    const issued = await clientCredentials(harness, credentials, { resource, scope: "orders:read" });
    assert.equal(issued.statusCode, 200, `${resource}: ${issued.body}`);
    const principal = await validator.validate(String((issued.json() as Record<string, string>).access_token));
    assert.deepEqual(principal.scopes, ["orders:read"]);
  }
  const refresh = (token: string) => harness.app.inject({
    method: "POST",
    url: `${harness.base}/token`,
    headers: { "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams({
      grant_type: "refresh_token", client_id: "orders-spa", refresh_token: token, resource: ORDERS,
    }).toString(),
  });
  const refreshed = await refresh(String(person.refresh_token));
  assert.equal(refreshed.statusCode, 200, refreshed.body);

  // An earlier URL carries no more rights than the resource has now.
  const { items } = (await harness.app.inject({
    url: `${harness.base}/v1/users`, headers: { authorization },
  })).json() as { items: { id: string; login: string }[] };
  const id = items.find(({ login }) => login === ADMIN.login)?.id;
  const removed = await harness.app.inject({
    method: "DELETE", url: `${harness.base}/v1/resources/orders/access/${id}`, headers: { authorization },
  });
  assert.ok(removed.statusCode < 300, removed.body);
  assert.equal((await refresh((refreshed.json() as Record<string, string>).refresh_token!)).statusCode, 400);
  await change({ serviceAccountScopes: [] });
  for (const resource of [ORDERS, moved])
    assert.equal((await clientCredentials(harness, credentials, { resource, scope: "orders:read" })).statusCode, 400);

  // It also does not open any other resource.
  const other = await harness.app.inject({
    method: "POST", url: `${harness.base}/v1/resources`, headers: { authorization },
    payload: { name: "stock", resource: "https://stock.example.test", audience: "stock", scopes: ["orders:read"], serviceAccountScopes: ["orders:read"] },
  });
  assert.equal(other.statusCode, 201, other.body);
  assert.equal((await clientCredentials(harness, credentials, { resource: "https://stock.example.test", scope: "orders:read" })).statusCode, 400);
});

test("a connection in use outlives the cleanup of expired entries and ends with the account", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.parse("2030-01-01T00:00:00Z") });
  const connectedAt = Date.now();
  const harness = await start(t);
  await bootstrap(harness);
  await assignTestResource(harness, "orders");
  const { database, lifecycle } = harness.server.identity;
  const tokens = await signIn(harness, {
    clientId: "orders-spa",
    redirectUri: "https://orders.example.test/callback",
    // Without these two the tokens end with the browser session.
    scope: "openid orders:read offline_access",
    prompt: "consent",
    resource: ORDERS,
  });
  const userId = identityId<"user">(String(claims(String(tokens.access_token)).sub));
  const grants = async () =>
    (await database.reads.oauthArtifacts.listByAccount(userId, "Grant", { limit: 50 })).items;
  let refreshToken = String(tokens.refresh_token);
  const refreshOnDay = async (day: number) => {
    t.mock.timers.setTime(connectedAt + day * 24 * 60 * 60 * 1_000);
    await database.transaction((repositories) =>
      repositories.oauthArtifacts.deleteExpired(new Date().toISOString()),
    );
    const response = await harness.app.inject({
      method: "POST",
      url: `${harness.base}/token`,
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({
        grant_type: "refresh_token",
        client_id: "orders-spa",
        refresh_token: refreshToken,
        resource: ORDERS,
      }).toString(),
    });
    if (response.statusCode === 200)
      refreshToken = String(response.json().refresh_token);
    return response;
  };
  // More than 14 days apart, and together longer than one refresh token lasts.
  for (const day of [20, 45, 70]) {
    const refreshed = await refreshOnDay(day);
    assert.equal(refreshed.statusCode, 200, `day ${day}: ${refreshed.body}`);
  }
  assert.ok((await grants()).length > 0);

  // Somebody else has to disable the first administrator.
  const login = "bea@example.test";
  const issued = await lifecycle.createPendingUser({
    actorId: userId, login, displayName: "Bea",
  });
  await lifecycle.redeemCredential({
    credential: issued.credential, password: "Bb2!another-horse-staple",
  });
  const other = await database.reads.users.findByNormalizedLogin(login);
  assert.ok(other);
  await lifecycle.assignAdministrator({ actorId: userId, userId: other.id });
  await lifecycle.disableUser({ actorId: other.id, userId });
  assert.deepEqual(await grants(), []);
  const refused = await refreshOnDay(71);
  assert.equal(refused.statusCode, 400, refused.body);
  assert.equal(refused.json().error, "invalid_grant");
});
