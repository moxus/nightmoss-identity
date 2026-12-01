import assert from "node:assert/strict";
import { test } from "node:test";
import { totpCode } from "@nightmoss-identity/identity-services";
import type { InjectOptions } from "fastify";
import {
  ADMIN,
  administratorToken,
  bootstrap,
  sha256,
  start,
  type Harness,
} from "./support.js";

const SESSION_COOKIE = "__Host-nightmoss-admin";
const SESSION_MODEL = "AdminConsoleSession";

const browser = ({ app, base, config }: Harness) => {
  const cookies = new Map<string, string>();
  const request = async (url: string, options: Omit<InjectOptions, "url"> = {}) => {
    const path = new URL(url, "https://id.example.test");
    const response = await app.inject({
      ...options,
      url: path.pathname + path.search,
      headers: {
        cookie: [...cookies].map(([name, value]) => `${name}=${value}`).join("; "),
        ...options.headers,
      },
    });
    for (const header of [response.headers["set-cookie"] ?? []].flat()) {
      const [pair] = header.split(";", 1);
      const offset = pair?.indexOf("=") ?? -1;
      if (pair === undefined || offset < 0) continue;
      cookies.set(pair.slice(0, offset), pair.slice(offset + 1));
    }
    return response;
  };

  const signIn = async (credentials = ADMIN, requireMfa = false): Promise<string> => {
    let response = await request(`${base}/admin/login`);
    const cookie = String(response.headers["set-cookie"]);
    assert.match(cookie, /HttpOnly; SameSite=Lax; Max-Age=900/u);
    assert.equal(cookie.endsWith("; Secure"), config.issuer.startsWith("https:"));
    let mfa = false;
    for (let step = 0; step < 15; step += 1) {
      if (response.statusCode === 302 || response.statusCode === 303) {
        const location = String(response.headers.location);
        if (location.includes(`${base}/admin/callback?`)) {
          assert.equal(mfa, requireMfa);
          return location;
        }
        response = await request(location);
        continue;
      }

      assert.equal(response.statusCode, 200, response.body);
      const action = /<form method="post" action="([^"]+)"/u.exec(response.body)?.[1];
      const csrf = /name="csrf" value="([^"]+)"/u.exec(response.body)?.[1];
      const ticket = /name="ticket" value="([^"]+)"/u.exec(response.body)?.[1];
      assert.ok(action && csrf, response.body);
      const form = new URLSearchParams({ csrf });
      if (ticket !== undefined) form.set("ticket", ticket);
      if (action.endsWith("/confirm")) {
        const [summary, details] = response.body.split("<details>");
        assert.match(summary!, /Access to <strong>Nightmoss Identity<\/strong>/u);
        assert.match(summary!, /<li>Sign you in<\/li>/u);
        assert.match(summary!, /View user accounts/u);
        assert.match(summary!, /Manage users and account recovery/u);
        assert.doesNotMatch(summary!, /identity:users:/u);
        assert.match(details!, /identity:users:write/u);
      }
      if (action.endsWith("/login")) {
        form.set("login", credentials.login);
        form.set("password", credentials.password);
      }
      if (action.endsWith("/second-factor/choice")) form.set("choice", "continue");
      if (action.endsWith("/second-factor/enroll")) {
        assert.match(response.body, /This deployment requires a second sign-in step/u);
        const uri = /href="(otpauth:[^"]+)"/u.exec(response.body)?.[1];
        assert.ok(uri);
        const secret = new URL(uri.replaceAll("&amp;", "&")).searchParams.get("secret");
        assert.ok(secret);
        const current = await request(`${base}/admin/session`);
        assert.equal(current.statusCode, 401);
        form.set("code", totpCode(secret, Math.floor(Date.now() / 30_000)));
        mfa = true;
      }
      response = await request(action, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        payload: form.toString(),
      });
    }
    assert.fail("Console login did not return to its callback");
  };

  return { cookies, request, signIn };
};

test("console exchanges a browser-bound PKCE code, authenticates management requests and logs out", async (t) => {
  const harness = await start(t, { issuer: "https://id.example.test/identity" });
  await bootstrap(harness);
  const cliToken = await administratorToken(harness);
  const client = browser(harness);
  const path = harness.base;
  const callback = await client.signIn();
  const badState = new URL(callback);
  badState.searchParams.set("state", "x".repeat(43));
  assert.equal((await client.request(badState.href)).statusCode, 400);
  assert.equal((await harness.app.inject({ url: new URL(callback).pathname + new URL(callback).search })).statusCode, 400);

  const complete = await client.request(callback);
  assert.equal(complete.statusCode, 302, complete.body);
  assert.equal(complete.headers.location, `${path}/admin/`);
  assert.match(String(complete.headers["set-cookie"]), /__Host-nightmoss-admin=[\w-]{43}; Path=\/; HttpOnly; SameSite=Lax; Max-Age=\d+; Secure/u);
  assert.equal((await client.request(callback)).statusCode, 400);

  const session = await client.request(`${path}/admin/session`);
  assert.equal(session.statusCode, 200, session.body);
  assert.equal(session.headers["cache-control"], "no-store");
  const { user, csrfToken } = session.json<{ user: { id: string; displayName: string }; csrfToken: string }>();
  assert.deepEqual(session.json(), { user: { id: user.id, displayName: ADMIN.displayName }, csrfToken });
  assert.match(csrfToken, /^[\w-]{43}$/u);

  const users = `${path}/v1/users`;
  assert.equal((await client.request(users)).statusCode, 200);
  const write = (headers: Record<string, string>) => client.request(users, {
    method: "POST",
    headers,
    payload: { login: "new@example.test", displayName: "New User" },
  });
  const origin = new URL(harness.config.issuer).origin;
  assert.equal((await write({ origin })).statusCode, 403);
  assert.equal((await write({ origin, "x-csrf-token": "x".repeat(43) })).statusCode, 403);
  assert.equal((await write({ origin: "https://other.example.test", "x-csrf-token": csrfToken })).statusCode, 403);
  assert.equal((await write({ origin, "x-csrf-token": csrfToken })).statusCode, 201);
  assert.equal((await client.request(users, { headers: { authorization: "Bearer invalid" } })).statusCode, 401);
  assert.equal((await harness.app.inject({ url: users, headers: { authorization: `Bearer ${cliToken}` } })).statusCode, 200);

  const sessionCookie = client.cookies.get(SESSION_COOKIE);
  assert.ok(sessionCookie);
  assert.equal((await client.request(`${path}/admin/logout`, { method: "POST" })).statusCode, 403);
  const logout = await client.request(`${path}/admin/logout`, {
    method: "POST",
    headers: { origin, "x-csrf-token": csrfToken },
  });
  assert.equal(logout.statusCode, 204);
  assert.match(String(logout.headers["set-cookie"]), /Max-Age=0/u);
  client.cookies.set(SESSION_COOKIE, sessionCookie);
  assert.equal((await client.request(users)).statusCode, 401);
});

test("console rejects non-administrators and existing sessions after administrator revocation", async (t) => {
  const harness = await start(t);
  await bootstrap(harness);
  const { lifecycle, database } = harness.server.identity;
  const admin = await database.reads.users.findByNormalizedLogin(ADMIN.login);
  assert.ok(admin);
  const credentials = { ...ADMIN, login: "member@example.test", displayName: "Member" };
  const pending = await lifecycle.createPendingUser({ ...credentials, actorId: admin.id });
  await lifecycle.redeemCredential({ credential: pending.credential, password: credentials.password });
  const client = browser(harness);
  const rejected = await client.request(await client.signIn(credentials));
  assert.equal(rejected.statusCode, 403, rejected.body);
  assert.equal((await client.request("/admin/session")).statusCode, 401);

  const headers = { authorization: `Bearer ${await administratorToken(harness)}` };
  const url = `/v1/users/${pending.user.id}/administrator`;
  assert.equal((await harness.app.inject({ method: "PUT", url })).statusCode, 401);
  assert.deepEqual((await harness.app.inject({ url, headers })).json(), { administrator: false });
  assert.equal((await harness.app.inject({ method: "PUT", url, headers })).statusCode, 204);
  const approved = await client.request(await client.signIn(credentials));
  assert.equal(approved.statusCode, 302, approved.body);
  assert.equal((await client.request("/admin/session")).statusCode, 200);
  assert.equal((await harness.app.inject({ method: "DELETE", url, headers })).statusCode, 204);
  assert.equal((await client.request("/admin/session")).statusCode, 401);
  assert.equal((await client.request("/v1/users")).statusCode, 401);
  assert.equal((await harness.app.inject({ method: "PUT", url, headers })).statusCode, 204);
  assert.equal((await client.request("/admin/session")).statusCode, 401);
});

test("console requires configured MFA and rejects expired session cookies", async (t) => {
  const harness = await start(t, { environment: { IDENTITY_REQUIRE_SECOND_FACTOR: "true" } });
  await bootstrap(harness);
  const client = browser(harness);
  const approved = await client.request(await client.signIn(ADMIN, true));
  assert.equal(approved.statusCode, 302, approved.body);
  assert.equal((await client.request("/admin/session")).statusCode, 200);

  const cookie = client.cookies.get(SESSION_COOKIE);
  assert.ok(cookie);
  const { database } = harness.server.identity;
  const stored = await database.reads.oauthArtifacts.find(SESSION_MODEL, sha256(cookie));
  assert.ok(stored);
  await database.transaction((r) => r.oauthArtifacts.upsert({
    ...stored,
    expiresAt: new Date(Date.now() - 1_000).toISOString(),
  }));
  assert.equal((await client.request("/admin/session")).statusCode, 401);
  assert.equal((await client.request("/v1/users")).statusCode, 401);
});

test("the console signs in on an HTTP loopback development issuer", async (t) => {
  const harness = await start(t, { issuer: "http://127.0.0.1:8080" });
  await bootstrap(harness);
  const client = browser(harness);
  const approved = await client.request(await client.signIn());
  assert.equal(approved.statusCode, 302, approved.body);
  assert.equal((await client.request("/admin/session")).statusCode, 200);
});

test("an expired browser callback offers a fresh administrator sign-in", async (t) => {
  const harness = await start(t);
  const response = await harness.app.inject({
    url: harness.base + "/admin/callback",
    headers: { accept: "text/html" },
  });
  assert.equal(response.statusCode, 400);
  assert.match(response.body, /href="\.\/login"/u);
});
