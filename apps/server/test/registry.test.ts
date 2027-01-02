import assert from "node:assert/strict";
import { test } from "node:test";
import { buildServer } from "../src/app.js";
import {
  administratorToken,
  assignTestResource,
  bootstrap,
  claims,
  clientCredentials,
  sha256,
  signIn,
  start,
  WEB_SECRET,
} from "./support.js";

test("management registry persists writes, protects built-in records, and supplies live issuer policy", async (t) => {
  const harness = await start(t, {
    environment: { IDENTITY_ALLOW_DYNAMIC_REGISTRATION: "true" },
  });
  const { app, base } = harness;
  await bootstrap(harness);
  const authorization = `Bearer ${await administratorToken(harness)}`;
  const resources = `${base}/v1/resources`;
  const applications = `${base}/v1/applications`;

  assert.equal((await app.inject({ url: resources })).statusCode, 401);
  const builtin = await app.inject({
    url: applications,
    headers: { authorization },
  });
  assert.equal(builtin.statusCode, 200, builtin.body);
  assert.match(builtin.body, /"builtin"/u);
  assert.doesNotMatch(builtin.body, /secretHash|sha256:/u);
  assert.equal(
    (
      await app.inject({
        method: "PATCH",
        url: `${resources}/identity-management`,
        headers: { authorization },
        payload: { scopes: ["changed"] },
      })
    ).statusCode,
    409,
  );
  assert.equal(
    (
      await app.inject({
        method: "PATCH",
        url: `${applications}/nightmoss-identity-cli`,
        headers: { authorization },
        payload: { name: "Changed" },
      })
    ).statusCode,
    409,
  );

  const indicator = "https://inventory.example.test/api";
  const resource = {
    name: "inventory",
    resource: indicator,
    audience: "inventory-api",
    scopes: ["inventory:read", "inventory:write"],
    serviceAccountScopes: ["inventory:read", "inventory:write"],
    dynamicClientScopes: ["inventory:read"],
  };
  const created = await app.inject({
    method: "POST",
    url: resources,
    headers: { authorization },
    payload: resource,
  });
  assert.equal(created.statusCode, 201, created.body);
  const duplicate = await app.inject({
    method: "POST",
    url: resources,
    headers: { authorization },
    payload: {
      ...resource,
      name: "other",
      resource: "https://other.example.test/api",
    },
  });
  assert.equal(duplicate.statusCode, 409, duplicate.body);

  const adminId = String(claims(authorization.slice(7)).sub);
  const membership = resources + "/inventory/access/" + adminId;
  const grant = await app.inject({ method: "PUT", url: membership, headers: { authorization } });
  assert.equal(grant.statusCode, 200, grant.body);
  const clientId = "inventory-browser";
  const redirectUri = "https://inventory.example.test/callback";
  const registered = await app.inject({
    method: "POST",
    url: applications,
    headers: { authorization },
    payload: {
      clientId,
      redirectUris: [redirectUri],
      secretHash: `sha256:${sha256(WEB_SECRET)}`,
    },
  });
  assert.equal(registered.statusCode, 201, registered.body);
  assert.doesNotMatch(registered.body, /secretHash|sha256:/u);
  const tokens = await signIn(harness, {
    clientId,
    redirectUri,
    clientSecret: WEB_SECRET,
    scope: "openid inventory:write",
    resource: indicator,
  });
  const token = claims(tokens.access_token!);
  assert.equal(token.aud, resource.audience);
  assert.equal(token.scope, "inventory:write");

  const account = await app.inject({
    method: "POST",
    url: `${base}/v1/service-accounts`,
    headers: { authorization },
    payload: { displayName: "Inventory job" },
  });
  assert.equal(account.statusCode, 201, account.body);
  const machine = await app.inject({
    method: "POST",
    url: `${base}/v1/service-accounts/${account.json().id}/clients`,
    headers: { authorization },
    payload: {
      resource: resource.name,
      clientName: "Inventory import",
      scopes: ["inventory:read"],
    },
  });
  assert.equal(machine.statusCode, 201, machine.body);
  const goodMachineToken = await clientCredentials(harness, machine.json(), {
    resource: indicator,
    scope: "inventory:read",
  });
  assert.equal(goodMachineToken.statusCode, 200, goodMachineToken.body);
  assert.equal(
    claims(goodMachineToken.json().access_token).scope,
    "inventory:read",
  );
  const excessMachineToken = await clientCredentials(harness, machine.json(), {
    resource: indicator,
    scope: "inventory:write",
  });
  assert.equal(excessMachineToken.statusCode, 400, excessMachineToken.body);

  const selfRegistered = await app.inject({
    method: "POST",
    url: `${base}/reg`,
    payload: {
      client_name: "Inventory DCR client",
      application_type: "web",
      redirect_uris: [redirectUri],
      scope: "openid inventory:read",
    },
  });
  assert.equal(selfRegistered.statusCode, 201, selfRegistered.body);
  const publicClient = selfRegistered.json().client_id as string;
  const publicTokens = await signIn(harness, {
    clientId: publicClient,
    redirectUri,
    scope: "openid inventory:read",
    resource: indicator,
  });
  assert.equal(claims(publicTokens.access_token!).scope, "inventory:read");
  const currentClients = await app.inject({
    url: applications,
    headers: { authorization },
  });
  assert.ok(
    currentClients
      .json()
      .items.some(
        (item: { clientId: string; source: string }) =>
          item.clientId === publicClient && item.source === "self-registered",
      ),
    currentClients.body,
  );

  await assert.rejects(
    signIn(harness, {
      clientId: publicClient,
      redirectUri,
      scope: "openid inventory:read",
      resource: indicator,
      async beforeExchange() {
        const updated = await app.inject({
          method: "PATCH",
          url: `${resources}/inventory`,
          headers: { authorization },
          payload: {
            version: 0,
            dynamicClientScopes: [],
            serviceAccountScopes: ["inventory:write"],
          },
        });
        assert.equal(updated.statusCode, 200, updated.body);
        assert.equal(updated.json().version, 1);
      },
    }),
    /invalid_target/u,
  );
  const staleMachineToken = await clientCredentials(harness, machine.json(), {
    resource: indicator,
    scope: "inventory:read",
  });
  assert.equal(staleMachineToken.statusCode, 400, staleMachineToken.body);

  const renamed = await app.inject({
    method: "PATCH",
    url: `${applications}/${clientId}`,
    headers: { authorization },
    payload: { version: 0, name: "Inventory interface", secretHash: null },
  });
  assert.equal(renamed.statusCode, 200, renamed.body);
  assert.equal(renamed.json().confidential, false);
  const publicAfterUpdate = await signIn(harness, {
    clientId,
    redirectUri,
    scope: "openid",
  });
  assert.match(publicAfterUpdate.id_token!, /^ey/u);

  const restarted = await buildServer(harness.config, { logger: false });
  t.after(() => restarted.close());
  const clientList = await restarted.app.inject({
    url: applications,
    headers: { authorization },
  });
  assert.equal(clientList.statusCode, 200, clientList.body);
  assert.match(clientList.body, /Inventory interface/u);
  const auditList = await restarted.app.inject({
    url: `${base}/v1/audit`,
    headers: { authorization },
  });
  for (const type of [
    "resource.created",
    "resource.updated",
    "application.created",
    "application.updated",
  ])
    assert.ok(auditList.body.includes(`identity.${type}`), auditList.body);
});

test("resource access is shared by person and resource, audited and migrated once", async t => {
  const h = await start(t);
  await bootstrap(h);
  const identity = h.server.identity;
  const bearer = await administratorToken(h);
  const id = String(claims(bearer).sub);
  const headers = { authorization: "Bearer " + bearer };
  const path = "/v1/resources/orders/access";
  const check = async (url: string) => {
    const res = await h.app.inject({ url, headers });
    assert.equal(res.statusCode, 200, res.body);
    return res.json();
  };
  assert.deepEqual(await check(path), { mode: "assigned", userIds: [] });
  assert.equal((await h.app.inject({ method: "PUT", url: path + "/" + id })).statusCode, 401);
  for (const method of ["PUT", "PUT", "DELETE", "DELETE"] as const) {
    const res = await h.app.inject({ method, url: path + "/" + id, headers });
    assert.equal(res.statusCode, 200, res.body);
    assert.deepEqual((await check("/v1/users/" + id + "/resource-access")).items,
      [
        { name: "identity-management", mode: "administrator", assigned: false },
        { name: "orders", mode: "assigned", assigned: method === "PUT" },
      ]);
  }
  const member = await h.app.inject({ method: "POST", url: "/v1/users", headers, payload: { login: "member@example.test", displayName: "Member" } });
  assert.equal(member.statusCode, 201, member.body);
  const memberId = member.json().user?.id ?? member.json().id;
  assert.deepEqual((await check("/v1/users/" + memberId + "/resource-access")).items,
    [{ name: "orders", mode: "assigned", assigned: false }]);
  const events = (await check("/v1/audit")).items as { type: string }[];
  assert.equal(events.filter(e => e.type === "identity.resource.access.granted").length, 1);
  assert.equal(events.filter(e => e.type === "identity.resource.access.revoked").length, 1);
  assert.equal((await h.app.inject({ method: "PUT", url: "/v1/resources/identity-management/access", headers, payload: { mode: "all-people" } })).statusCode, 409);
  const machine = await h.app.inject({ method: "POST", url: "/v1/service-accounts", headers, payload: { displayName: "Import" } });
  assert.equal((await h.app.inject({ method: "PUT", url: path + "/" + machine.json().id, headers })).statusCode, 404);

  // Recreate the pre-feature storage layout: resource definitions, no access policy or migration marker.
  const newResource = { name: "archive", resource: "https://archive.example.test", scopes: ["archive:read"] };
  assert.equal((await h.app.inject({ method: "POST", url: "/v1/resources", headers, payload: newResource })).statusCode, 201);
  await identity.database.transaction(async repos => { await repos.oauthArtifacts.destroy("ResourceAccessMigration", "v1"); });
  await identity.registry.migrateResourceAccess();
  assert.equal((await check(path)).mode, "all-people");
  assert.equal((await check("/v1/resources/archive/access")).mode, "all-people");
  const update = await h.app.inject({ method: "PUT", url: path, headers, payload: { mode: "assigned" } });
  assert.equal(update.statusCode, 200, update.body);
  await identity.registry.migrateResourceAccess();
  assert.equal((await check(path)).mode, "assigned");
});

test("administrator branding API updates live interactions and persists overrides", async t => {
  const h = await start(t);
  await bootstrap(h);
  const headers = { authorization: "Bearer " + await administratorToken(h) };
  const url = "/v1/application-branding?clientId=wiki";
  const logoPngBase64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9ZlWQAAAAASUVORK5CYII=";
  const branding = { accentColor: "#620099", logoPngBase64 };
  assert.equal((await h.app.inject({ method: "PUT", url, payload: branding })).statusCode, 401);
  for (const payload of [{ accentColor: "red" }, { logoPngBase64: "aGVsbG8=" }, { logoAsset: "/tmp/example.png" }]) {
    assert.equal((await h.app.inject({ method: "PUT", url, headers, payload })).statusCode, 400);
  }
  const first = await h.app.inject({ url: "/auth?" + new URLSearchParams({
    response_type: "code", client_id: "wiki", scope: "openid",
    redirect_uri: "https://wiki.example.test/callback", code_challenge_method: "S256",
    code_challenge: sha256("v".repeat(64)),
  }) });
  assert.equal(first.statusCode, 303, first.body);
  const interaction = { url: String(first.headers.location), headers: {
    cookie: [first.headers["set-cookie"] ?? []].flat().map(c => c.split(";")[0]).join("; "),
  } };
  assert.equal((await h.app.inject({ method: "PUT", url, headers, payload: branding })).statusCode, 204);
  const login = await h.app.inject(interaction);
  assert.equal(login.statusCode, 200);
  assert.ok(login.body.includes("--primary: #620099"));
  assert.ok(login.body.includes("data:image/png;base64," + logoPngBase64));
  const other = await buildServer(h.config, { logger: false });
  t.after(() => other.close());
  assert.deepEqual((await other.app.inject({ url, headers })).json(), branding);
  assert.equal((await other.app.inject({ method: "PUT", url, headers, payload: {} })).statusCode, 204);
  assert.deepEqual((await other.app.inject({ url, headers })).json(), {});
  assert.equal((await other.app.inject({ method: "DELETE", url, headers })).statusCode, 204);
  assert.deepEqual((await other.app.inject({ url, headers })).json(), {});
  assert.ok(!(await h.app.inject(interaction)).body.includes("--primary: #620099"));
});

test("an administrator turns the selection per connection on and off", async (t) => {
  const details = {
    type: "https://orders.example.test/authorization/region",
    optionsUrl: "https://orders.example.test/authorization-options/v1",
  };
  const resource = "https://orders.example.test/api";
  const harness = await start(t, {
    fetch: async (url) => {
      assert.equal(String(url), details.optionsUrl);
      return Response.json([
        { identifier: "north", name: "North", actions: ["read"] },
        { identifier: "south", name: "South", actions: ["read"] },
      ]);
    },
  });
  await bootstrap(harness);
  const headers = { authorization: `Bearer ${await administratorToken(harness)}` };
  const url = `${harness.base}/v1/resources/orders`;
  const change = async (payload: object, expected = 200) => {
    const response = await harness.app.inject({ method: "PATCH", url, headers, payload });
    assert.equal(response.statusCode, expected, response.body);
    return response.json() as Record<string, unknown>;
  };
  const account = await harness.app.inject({ method: "POST", url: `${harness.base}/v1/service-accounts`, headers, payload: { displayName: "Import" } });
  const createMachine = () => harness.app.inject({
    method: "POST", url: `${harness.base}/v1/service-accounts/${account.json().id}/clients`, headers,
    payload: { resource: "orders", clientName: "Import", scopes: ["orders:read"] },
  });
  const machine = (await createMachine()).json();
  const machineToken = () => clientCredentials(harness, machine, { resource, scope: "orders:read" });
  assert.equal((await machineToken()).statusCode, 200);
  await change({ authorizationDetails: { ...details, optionsUrl: "http://orders.example.test/options" } }, 400);
  assert.deepEqual((await change({ authorizationDetails: details })).authorizationDetails, details);
  assert.deepEqual((await change({ audience: "orders" })).authorizationDetails, details, "other changes keep it");
  assert.equal((await createMachine()).statusCode, 400);
  assert.equal((await machineToken()).json().error, "invalid_target");
  await assignTestResource(harness, "orders");

  const login = (selection?: Record<string, string>) => signIn(harness, {
    clientId: "orders-spa",
    redirectUri: "https://orders.example.test/callback",
    scope: "openid orders:read",
    resource,
    ...(selection === undefined ? {} : { selection }),
  });
  const south = JSON.stringify([resource, "south"]);
  const connect = (key: string) => login({ entry: key, [`level ${key}`]: "read" });
  const selected = claims((await connect(south)).access_token!);
  assert.deepEqual(selected.authorization_details, [
    { type: details.type, locations: [resource], identifier: "south", actions: ["read"] },
  ]);

  // Connections can be told apart and ended one at a time.
  const north = JSON.stringify([resource, "north"]);
  const [first, second] = [await connect(south), await connect(north)];
  const refresh = async (tokens: Record<string, string>) => {
    const response = await harness.app.inject({
      method: "POST", url: `${harness.base}/token`,
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({ grant_type: "refresh_token", client_id: "orders-spa", refresh_token: tokens.refresh_token!, resource }).toString(),
    });
    return response.json() as Record<string, string>;
  };
  const renewed = await refresh(first);
  const person = String(claims(headers.authorization.slice(7)).sub);
  const connections = `${harness.base}/v1/users/${person}/connections`;
  const listed = async () => {
    const response = await harness.app.inject({ url: connections, headers });
    assert.equal(response.statusCode, 200, response.body);
    assert.ok(!response.body.includes(renewed.refresh_token!));
    return response.json().items as { id: string; clientName: string; resources: { name: string; scopes: string[]; authorizationDetails: object[] }[] }[];
  };
  const idOf = (tokens: Record<string, string>) => String(claims(tokens.access_token!).grant_id);
  const entry = (await listed()).filter(({ id }) => id === idOf(first));
  assert.equal(entry.length, 1);
  assert.equal(idOf(renewed), idOf(first));
  assert.deepEqual([entry[0]!.clientName, entry[0]!.resources], ["orders-spa", [{
    name: "orders", resource, scopes: ["orders:read"],
    authorizationDetails: [{ type: details.type, identifier: "south", actions: ["read"] }],
  }]]);
  // The record stays complete when the application uses an earlier URL.
  await change({ resource: "https://orders.example.test/v2" });
  const moved = "https://orders.example.test/v2";
  const earlier = await connect(JSON.stringify([moved, "north"]));
  const [shown] = (await listed()).filter(({ id }) => id === idOf(earlier));
  assert.deepEqual(shown!.resources.map(({ name, authorizationDetails }) => [name, authorizationDetails]), [
    ["orders", [{ type: details.type, identifier: "north", actions: ["read"] }]],
  ]);
  await change({ resource });
  const end = (path: string) => harness.app.inject({ method: "DELETE", url: path, headers });
  assert.equal((await harness.app.inject({ url: connections })).statusCode, 401);
  assert.equal((await end(`${harness.base}/v1/users/${account.json().id}/connections/${idOf(first)}`)).statusCode, 404);
  assert.equal((await end(`${connections}/${idOf(first)}`)).statusCode, 204);
  assert.equal((await end(`${connections}/${idOf(first)}`)).statusCode, 404);
  assert.equal((await refresh(renewed)).error, "invalid_grant");
  assert.ok((await refresh(second)).access_token);
  assert.ok((await listed()).every(({ id }) => id !== idOf(first)));
  const audit = await harness.app.inject({ url: `${harness.base}/v1/audit?order=desc&limit=1`, headers });
  assert.deepEqual(audit.json().items.map((event: { type: string; data: object }) => [event.type, event.data]), [
    ["identity.connection.ended", { clientId: "orders-spa", connection: idOf(first) }],
  ]);

  assert.equal("authorizationDetails" in (await change({ authorizationDetails: null })), false);
  const count = (await listed()).length;
  const open = claims((await login()).access_token!);
  assert.equal((await listed()).length, count + 1);
  const { oauthArtifacts } = harness.server.identity.database.reads;
  const sessions = (await oauthArtifacts.listByModel("Session", { limit: 200 })).items;
  await harness.server.identity.database.transaction(async (repositories) => {
    for (const { id } of sessions) await repositories.oauthArtifacts.destroy("Session", id);
  });
  const left = await listed();
  assert.ok(left.length > 0 && left.every(({ resources }) => resources.some(({ authorizationDetails }) => authorizationDetails.length > 0)),
    "without its browser session only a connection with a selection can go on");
  assert.equal("authorization_details" in open, false);
});
