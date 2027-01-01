import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import Fastify from "fastify";
import {
  createIdentityOidcRuntime,
  generateDevelopmentJwks,
} from "../src/index.js";
import { InMemoryOidcArtifactStore } from "./in-memory-store.js";

const RESOURCE = "https://id.example.test/mcp";
const REDIRECT = "https://client.example/callback";
const FORM = { "content-type": "application/x-www-form-urlencoded" };

/** A provider whose metadata hosts answer with `document(url)`. */
const start = async (
  t: { after(fn: () => unknown): void },
  document: (url: string) => Record<string, unknown> = () => ({}),
) => {
  const fetched: string[] = [];
  const runtime = createIdentityOidcRuntime(
    { authenticatePassword: async () => null, findAccountById: async () => null },
    new InMemoryOidcArtifactStore(),
    {
      issuer: "https://id.example.test/identity",
      jwks: generateDevelopmentJwks(),
      cookieKeys: ["a".repeat(48), "b".repeat(48)],
      interactionCsrfKey: "c".repeat(48),
      resources: [
        { resource: RESOURCE, audience: "mcp", scopes: ["app:read"], dynamicClientScopes: ["app:read"] },
      ],
      fetch: async (input) => {
        const url = String(input);
        fetched.push(url);
        return Response.json(
          {
            client_id: url,
            client_name: "Metadata client",
            redirect_uris: [REDIRECT],
            grant_types: ["authorization_code"],
            response_types: ["code"],
            token_endpoint_auth_method: "none",
            ...document(url),
          },
          { headers: { "cache-control": "max-age=86400" } },
        );
      },
    },
  );
  const app = Fastify({ logger: false });
  await runtime.registerHttp(app);
  t.after(() => app.close());
  return { app, runtime, fetched };
};

const parameters = (clientId: string, redirectUri = REDIRECT) =>
  new URLSearchParams({
    response_type: "code",
    client_id: clientId,
    redirect_uri: redirectUri,
    scope: "openid",
    code_challenge: createHash("sha256").update("v".repeat(64)).digest("base64url"),
    code_challenge_method: "S256",
  }).toString();

test("provider endpoints answer only at their exact paths", async (t) => {
  const { app, fetched } = await start(t);
  for (const path of ["/auth/", "/AUTH", "/Auth", "/auth/x/", "/auth//"]) {
    const response = await app.inject({
      url: `/identity${path}?${parameters("https://client.example/a")}`,
    });
    assert.equal(response.statusCode, 404, path);
  }
  for (const path of ["/token/", "/TOKEN", "/request/", "/REQUEST", "/token/revocation/", "/Token/Revocation"]) {
    const response = await app.inject({
      method: "POST",
      url: `/identity${path}`,
      headers: FORM,
      payload: parameters("https://client.example/a"),
    });
    assert.equal(response.statusCode, 404, path);
  }
  assert.deepEqual(fetched, []);

  // Everything a client legitimately uses is still there.
  for (const [method, path] of [
    ["GET", "/jwks"],
    ["GET", "/.well-known/openid-configuration"],
    ["GET", "/.well-known/oauth-authorization-server"],
    ["GET", "/session/end"],
    ["GET", "/session/end/success"],
    ["OPTIONS", "/token"],
    ["OPTIONS", "/token/revocation"],
    ["OPTIONS", "/request"],
    ["OPTIONS", "/me"],
    ["OPTIONS", "/jwks"],
  ] as const) {
    const response = await app.inject({
      method,
      url: `/identity${path}`,
      ...(method === "OPTIONS"
        ? { headers: { origin: "https://spa.example", "access-control-request-method": "POST" } }
        : {}),
    });
    assert.ok(response.statusCode < 300, `${method} ${path}: ${response.statusCode}`);
  }
  for (const method of ["GET", "POST"] as const)
    assert.equal((await app.inject({ method, url: "/identity/me" })).statusCode, 401);
  const confirm = await app.inject({ method: "POST", url: "/identity/session/end/confirm", headers: FORM });
  assert.notEqual(confirm.statusCode, 404);
  const resume = await app.inject({ url: "/identity/auth/unknown-interaction" });
  assert.equal(resume.statusCode, 400);
});

test("a failed client renewal is logged without its message", async (t) => {
  const artifacts = new InMemoryOidcArtifactStore();
  artifacts.find = async () => { throw new RangeError("secret-value"); };
  const runtime = createIdentityOidcRuntime(
    { authenticatePassword: async () => null, findAccountById: async () => null },
    artifacts,
    {
      issuer: "https://id.example.test/identity",
      jwks: generateDevelopmentJwks(),
      cookieKeys: ["a".repeat(48), "b".repeat(48)],
      interactionCsrfKey: "c".repeat(48),
      resources: [{ resource: RESOURCE, audience: "mcp", scopes: ["app:read"] }],
    },
  );
  const logged = Promise.withResolvers<string>();
  const app = Fastify({ logger: { stream: { write: logged.resolve } } });
  t.after(() => app.close());
  await runtime.registerHttp(app);
  runtime.provider.emit("grant.success", { oidc: { client: { clientId: "client" } } });
  const line = await logged.promise;
  assert.match(line, /Could not renew OAuth client/u);
  assert.match(line, /RangeError/u);
  assert.doesNotMatch(line, /secret-value/u);
});

test("every endpoint that takes a client id has a budget per address", async (t) => {
  const { app } = await start(t);
  for (const path of ["/request", "/token/revocation", "/token"]) {
    const send = (remoteAddress: string) =>
      app.inject({
        method: "POST",
        url: `/identity${path}`,
        remoteAddress,
        headers: FORM,
        payload: `${parameters("https://client.example/one")}&token=x`,
      });
    for (let index = 0; index < 60; index += 1)
      assert.notEqual((await send("10.0.0.1")).statusCode, 429, path);
    assert.equal((await send("10.0.0.1")).statusCode, 429, path);
    assert.notEqual((await send("10.0.0.2")).statusCode, 429, path);
  }
});

test("one address cannot cause unlimited metadata fetches", async (t) => {
  const { app, fetched } = await start(t);
  const send = (path: string, index: number, remoteAddress = "10.0.0.1") => {
    const query = parameters(`https://client.example/${path.length}/${index}`);
    return path === "/auth" || path === "/session/end"
      ? app.inject({ url: `/identity${path}?${query}`, remoteAddress })
      : app.inject({ method: "POST", url: `/identity${path}`, remoteAddress, headers: FORM, payload: `${query}&token=x` });
  };
  // The budget is shared, whichever endpoint is used.
  for (const path of ["/auth", "/request", "/token/revocation", "/session/end"])
    for (let index = 0; index < 20; index += 1) await send(path, index);
  assert.equal(fetched.length, 30);
  // Known clients keep working, and so do other addresses.
  assert.equal((await send("/auth", 0)).statusCode, 303);
  assert.equal(fetched.length, 30);
  assert.equal((await send("/auth", 1_000, "10.0.0.2")).statusCode, 303);
  assert.equal(fetched.length, 31);
});

test("the metadata document cache is bounded", async (t) => {
  const { runtime, fetched } = await start(t);
  const first = "https://client.example/0";
  await runtime.provider.Client.find(first);
  await runtime.provider.Client.find(first);
  assert.equal(fetched.length, 1);
  for (let index = 1; index <= 500; index += 1)
    await runtime.provider.Client.find(`https://client.example/${index}`);
  await runtime.provider.Client.find("https://client.example/500");
  assert.equal(fetched.length, 501);
  // The oldest entry made room for the last one.
  await runtime.provider.Client.find(first);
  assert.equal(fetched.length, 502);
});

test("metadata document clients follow the redirect rules of registered clients", async (t) => {
  const documents: Record<string, Record<string, unknown>> = {
    "/unlisted-scheme": { application_type: "native", redirect_uris: ["evil:/cb"] },
    "/mixed": { application_type: "native", redirect_uris: [REDIRECT, "evil:/cb"] },
    "/logout-elsewhere": { post_logout_redirect_uris: ["https://elsewhere.example/"] },
    // Refused by the provider itself, so registration must refuse it as well.
    "/native-https-loopback": { application_type: "native", redirect_uris: ["https://localhost/callback"] },
    "/web-loopback": { application_type: "web", redirect_uris: ["https://localhost/callback", "http://localhost/callback"] },
    "/listed-scheme": { application_type: "native", redirect_uris: ["cursor://anysphere.cursor-mcp/oauth/callback"] },
    "/reverse-domain": { application_type: "native", redirect_uris: ["com.example.app:/cb"] },
    // The shapes Claude, Claude Code and Visual Studio Code publish.
    "/claude": {},
    "/claude-code": { application_type: "native", redirect_uris: ["http://localhost/callback", "http://127.0.0.1/callback"] },
    "/vscode": { application_type: "native", redirect_uris: ["http://127.0.0.1:33418/", "https://vscode.dev/redirect"] },
    "/logout-same-origin": { post_logout_redirect_uris: ["https://client.example/bye"] },
  };
  const { app } = await start(t, (url) => documents[new URL(url).pathname] ?? {});
  const refused = ["/unlisted-scheme", "/mixed", "/logout-elsewhere", "/native-https-loopback"];
  for (const [path, document] of Object.entries(documents)) {
    const redirect = (document["redirect_uris"] as string[] | undefined)?.[0] ?? REDIRECT;
    // Twice: the second answer comes from the cached document.
    for (let round = 0; round < 2; round += 1) {
      const response = await app.inject({
        url: `/identity/auth?${parameters(`https://client.example${path}`, redirect)}`,
      });
      assert.equal(response.statusCode, refused.includes(path) ? 400 : 303, `${path}: ${response.body}`);
      if (!refused.includes(path))
        assert.match(String(response.headers.location), /\/identity\/interaction\//u, path);
    }
  }
});

test("a metadata document may list grant types this provider does not offer", async (t) => {
  const { app, runtime } = await start(t, (url) => ({
    grant_types: url.endsWith("/machine")
      ? ["urn:ietf:params:oauth:grant-type:jwt-bearer"]
      : [
          "authorization_code",
          "refresh_token",
          "urn:ietf:params:oauth:grant-type:jwt-bearer",
        ],
  }));
  const shared = "https://client.example/shared";
  const accepted = await app.inject({
    url: `/identity/auth?${parameters(shared)}`,
  });
  assert.equal(accepted.statusCode, 303, accepted.body);
  assert.match(String(accepted.headers.location), /^\/identity\/interaction\//u);
  assert.deepEqual((await runtime.provider.Client.find(shared))?.grantTypes, [
    "authorization_code",
    "refresh_token",
  ]);

  const machine = await app.inject({
    url: `/identity/auth?${parameters("https://client.example/machine")}`,
  });
  assert.equal(machine.statusCode, 400, machine.body);
});
