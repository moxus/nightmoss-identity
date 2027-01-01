import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test, type TestContext } from "node:test";
import { withHashedTokenIds } from "../src/secrets.js";
import Fastify, { type FastifyInstance } from "fastify";
import {
  createIdentityOidcRuntime,
  generateDevelopmentJwks,
  hashClientSecret,
  type IdentityAccountDirectory,
  type IdentityOidcAuditEvent,
  type IdentityOidcOptions,
  type OidcArtifactStore,
} from "../src/index.js";
import { InMemoryOidcArtifactStore } from "./in-memory-store.js";

const ISSUER = "https://id.example.test/identity";
const MCP = "https://id.example.test/mcp";
const MANAGEMENT = "https://id.example.test/management";

const accounts: IdentityAccountDirectory = {
  async authenticatePassword(login, password) {
    return login === "admin@example.test" && password === "correct-password"
      ? { id: "user-admin", login, displayName: "Admin", status: "active" }
      : null;
  },
  async findAccountById(id) {
    return id === "user-admin" || id === "service-builder"
      ? { id, login: id, displayName: id, status: "active" }
      : null;
  },
};

const options = (
  extra: Partial<IdentityOidcOptions> = {},
): IdentityOidcOptions => ({
  issuer: ISSUER,
  jwks: generateDevelopmentJwks(),
  cookieKeys: ["a".repeat(48), "b".repeat(48)],
  interactionCsrfKey: "c".repeat(48),
  secureCookies: false,
  resources: [
    {
      resource: MCP,
      audience: "app-mcp",
      scopes: ["app:read", "app:write"],
      dynamicClientScopes: ["app:read"],
    },
    {
      resource: MANAGEMENT,
      audience: "app-management",
      scopes: ["app:read", "app:admin"],
    },
  ],
  accessTokenTtlSeconds: 60,
  refreshTokenTtlSeconds: 15 * 60,
  ...extra,
});

const start = async (
  t: { after(fn: () => unknown): void },
  artifacts: OidcArtifactStore,
  extra: Partial<IdentityOidcOptions> = {},
  directory: IdentityAccountDirectory = accounts,
): Promise<FastifyInstance> => {
  const app = Fastify({ logger: false });
  await createIdentityOidcRuntime(directory, artifacts, options(extra)).registerHttp(
    app,
  );
  t.after(() => app.close());
  return app;
};

const VERIFIER = "v".repeat(64);
const authorizationUrl = (values: Record<string, string>): string =>
  `/identity/auth?${new URLSearchParams({
    response_type: "code",
    code_challenge: createHash("sha256").update(VERIFIER).digest("base64url"),
    code_challenge_method: "S256",
    state: "s",
    ...values,
  }).toString()}`;

const jar = () => {
  const cookies = new Map<string, string>();
  return {
    take(setCookie: string | readonly string[] | undefined): void {
      for (const header of setCookie === undefined ? [] : [setCookie].flat()) {
        const pair = header.split(";", 1)[0] ?? "";
        const at = pair.indexOf("=");
        if (at > 0) cookies.set(pair.slice(0, at), pair.slice(at + 1));
      }
    },
    header: (): string =>
      [...cookies].map(([name, value]) => `${name}=${value}`).join("; "),
  };
};

const csrf = (html: string): string => {
  const value = /name="csrf" value="([^"]+)"/u.exec(html)?.[1];
  assert.ok(value);
  return value;
};

/** Signs the administrator in and returns the consent page. */
const reachConsent = async (app: FastifyInstance, url: string) => {
  const cookies = jar();
  const first = await app.inject({ method: "GET", url });
  cookies.take(first.headers["set-cookie"]);
  assert.equal(first.statusCode, 303, first.body);
  const loginUrl = String(first.headers.location);
  assert.match(loginUrl, /^\/identity\/interaction\//u, loginUrl);
  const loginPage = await app.inject({
    method: "GET",
    url: loginUrl,
    headers: { cookie: cookies.header() },
  });
  cookies.take(loginPage.headers["set-cookie"]);
  const login = await app.inject({
    method: "POST",
    url: `${loginUrl}/login`,
    headers: {
      cookie: cookies.header(),
      "content-type": "application/x-www-form-urlencoded",
    },
    payload: new URLSearchParams({
      csrf: csrf(loginPage.body),
      login: "admin@example.test",
      password: "correct-password",
    }).toString(),
  });
  cookies.take(login.headers["set-cookie"]);
  assert.equal(login.statusCode, 303, login.body);
  const resumed = await app.inject({
    method: "GET",
    url: String(login.headers.location),
    headers: { cookie: cookies.header() },
  });
  cookies.take(resumed.headers["set-cookie"]);
  assert.equal(resumed.statusCode, 303, resumed.body);
  const consentUrl = String(resumed.headers.location);
  const page = await app.inject({
    method: "GET",
    url: consentUrl,
    headers: { cookie: cookies.header() },
  });
  cookies.take(page.headers["set-cookie"]);
  return { cookies, consentUrl, page };
};

/** Approves consent and exchanges the code. */
const finish = async (
  app: FastifyInstance,
  consent: Awaited<ReturnType<typeof reachConsent>>,
  clientId: string,
  redirectUri: string,
) => {
  assert.equal(consent.page.statusCode, 200, consent.page.body);
  const confirm = await app.inject({
    method: "POST",
    url: `${consent.consentUrl}/confirm`,
    headers: {
      cookie: consent.cookies.header(),
      "content-type": "application/x-www-form-urlencoded",
    },
    payload: new URLSearchParams({ csrf: csrf(consent.page.body) }).toString(),
  });
  consent.cookies.take(confirm.headers["set-cookie"]);
  assert.equal(confirm.statusCode, 303, confirm.body);
  const callback = await app.inject({
    method: "GET",
    url: String(confirm.headers.location),
    headers: { cookie: consent.cookies.header() },
  });
  const code = new URL(String(callback.headers.location)).searchParams.get(
    "code",
  );
  assert.ok(code, String(callback.headers.location));
  const token = await app.inject({
    method: "POST",
    url: "/identity/token",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: VERIFIER,
      resource: MCP,
    }).toString(),
  });
  assert.equal(token.statusCode, 200, token.body);
  return { code, token: token.json() as Record<string, string> };
};

const claims = (jwt: string): Record<string, unknown> =>
  JSON.parse(
    Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString("utf8"),
  ) as Record<string, unknown>;

const register = async (
  app: FastifyInstance,
  payload: Record<string, unknown>,
) => app.inject({ method: "POST", url: "/identity/reg", payload });

const metadataDocument = (
  clientId: string,
  extra: Record<string, unknown> = {},
): Response =>
  new Response(
    JSON.stringify({
      client_id: clientId,
      client_name: "Metadata client",
      redirect_uris: ["https://client.example/callback"],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      ...extra,
    }),
    { status: 200, headers: { "content-type": "application/json" } },
  );

test("a client metadata document cannot claim a service account identity", async (t) => {
  const honest = "https://client.example/honest.json";
  const app = await start(t, new InMemoryOidcArtifactStore(), {
    fetch: async (input) => {
      const url = String(input);
      if (url === honest) return metadataDocument(url);
      const key = new URL(url).searchParams.get("key") ?? "";
      return metadataDocument(url, {
        [key]:
          key === "managed_by"
            ? "identity-management"
            : key === "allowed_resource"
              ? MCP
              : "user-admin",
      });
    },
  });

  for (const key of ["service_account_id", "allowed_resource", "managed_by"]) {
    const clientId = `https://client.example/client.json?key=${key}`;
    const response = await app.inject({
      method: "GET",
      url: authorizationUrl({
        client_id: clientId,
        redirect_uri: "https://client.example/callback",
        scope: "app:read",
        resource: MCP,
      }),
    });
    assert.equal(response.statusCode, 400, `${key}: ${response.body}`);
    assert.equal(response.headers.location, undefined);
  }

  // The same document without the reserved fields is an ordinary client and
  // its tokens carry the person who signed in, never a claimed subject.
  const consent = await reachConsent(
    app,
    authorizationUrl({
      client_id: honest,
      redirect_uri: "https://client.example/callback",
      scope: "app:read offline_access",
      resource: MCP,
      prompt: "consent",
    }),
  );
  const { token } = await finish(
    app,
    consent,
    honest,
    "https://client.example/callback",
  );
  assert.equal(claims(token["access_token"] ?? "")["sub"], "user-admin");
});

test("a stored interactive client cannot act as a service account", async (t) => {
  const artifacts = new InMemoryOidcArtifactStore();
  // Shape an attacker would want: reserved fields on a browser client.
  await artifacts.upsert({
    model: "Client",
    id: "hybrid",
    payload: {
      client_id: "hybrid",
      client_name: "Hybrid",
      application_type: "web",
      redirect_uris: ["https://client.example/callback"],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      service_account_id: "service-builder",
      managed_by: "identity-management",
      allowed_resource: MCP,
    },
  });
  const app = await start(t, artifacts);
  const consent = await reachConsent(
    app,
    authorizationUrl({
      client_id: "hybrid",
      redirect_uri: "https://client.example/callback",
      scope: "app:read offline_access",
      resource: MCP,
      prompt: "consent",
    }),
  );
  const { token } = await finish(
    app,
    consent,
    "hybrid",
    "https://client.example/callback",
  );
  assert.equal(claims(token["access_token"] ?? "")["sub"], "user-admin");
});

test("self-registered clients only reach resources and scopes that opted in", async (t) => {
  const app = await start(t, new InMemoryOidcArtifactStore(), {
    staticClients: [
      {
        client_id: "first-party-ui",
        client_name: "First-party UI",
        redirect_uris: ["https://id.example.test/bff/callback"],
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
      },
    ],
  });

  for (const scope of ["app:admin", "app:write"]) {
    const refused = await register(app, {
      redirect_uris: ["https://client.example/callback"],
      application_type: "web",
      scope,
    });
    assert.equal(refused.statusCode, 400, refused.body);
    assert.equal(refused.json().error, "invalid_client_metadata");
  }

  const registered = await register(app, {
    client_name: "Management UI",
    redirect_uris: ["https://client.example/callback"],
    application_type: "web",
  });
  assert.equal(registered.statusCode, 201, registered.body);
  const clientId = String(registered.json().client_id);

  const emailRequest = await app.inject({ url: authorizationUrl({
    client_id: clientId, redirect_uri: "https://client.example/callback", scope: "openid email",
  }) });
  assert.equal(new URL(String(emailRequest.headers.location), ISSUER).searchParams.get("error"), "invalid_scope");

  // The management resource never opted in: the request ends before login.
  const management = await app.inject({
    method: "GET",
    url: authorizationUrl({
      client_id: clientId,
      redirect_uri: "https://client.example/callback",
      scope: "app:admin",
      resource: MANAGEMENT,
    }),
  });
  assert.equal(management.statusCode, 303, management.body);
  const refusal = new URL(String(management.headers.location));
  assert.equal(refusal.origin, "https://client.example");
  assert.equal(refusal.searchParams.get("error"), "invalid_target");

  // On the MCP resource only the opted-in scope survives.
  const consent = await reachConsent(
    app,
    authorizationUrl({
      client_id: clientId,
      scope: "app:read app:write offline_access",
      resource: MCP,
      prompt: "consent",
    }),
  );
  assert.equal(consent.page.statusCode, 200, consent.page.body);
  assert.match(consent.page.body, /registered itself and has not been verified/u);
  // redirect_uri was omitted; the page still names the destination.
  assert.match(consent.page.body, /<strong class="target">client\.example</u);
  assert.match(consent.page.body, /Access to: https:\/\/id\.example\.test\/mcp/u);
  assert.doesNotMatch(consent.page.body, /app:write/u);
  const { token } = await finish(
    app,
    consent,
    clientId,
    "https://client.example/callback",
  );
  assert.equal(claims(token["access_token"] ?? "")["scope"], "app:read");

  // An operator-configured client is trusted with the management resource
  // and is not flagged on the consent page.
  const firstParty = await reachConsent(
    app,
    authorizationUrl({
      client_id: "first-party-ui",
      redirect_uri: "https://id.example.test/bff/callback",
      scope: "app:admin",
      resource: MANAGEMENT,
      prompt: "consent",
    }),
  );
  assert.equal(firstParty.page.statusCode, 200, firstParty.page.body);
  assert.match(firstParty.page.body, /app:admin/u);
  assert.doesNotMatch(firstParty.page.body, /registered itself/u);
});

test("registered clients expire unless used and registration is audited", async (t) => {
  const artifacts = new InMemoryOidcArtifactStore();
  const events: IdentityOidcAuditEvent[] = [];
  const app = await start(t, artifacts, {
    audit: (event) => events.push(event),
    unusedDynamicClientTtlSeconds: 600,
  });
  const before = Date.now();
  const registered = await register(app, {
    client_name: "Short lived",
    redirect_uris: ["https://client.example/callback"],
    application_type: "web",
  });
  const clientId = String(registered.json().client_id);
  const stored = await artifacts.find("Client", clientId);
  assert.ok(stored?.expiresAt);
  assert.ok(stored.expiresAt.getTime() - before <= 601_000);
  assert.ok(stored.expiresAt.getTime() - before >= 599_000);

  const event = events.find((entry) => entry.event === "oauth.client.registered");
  assert.ok(event?.event === "oauth.client.registered");
  assert.equal(event.clientId, clientId);
  assert.deepEqual(event.redirectUris, ["https://client.example/callback"]);

  const consent = await reachConsent(
    app,
    authorizationUrl({
      client_id: clientId,
      redirect_uri: "https://client.example/callback",
      scope: "app:read",
      resource: MCP,
    }),
  );
  await finish(app, consent, clientId, "https://client.example/callback");
  const used = await artifacts.find("Client", clientId);
  assert.ok(used?.expiresAt);
  assert.ok(used.expiresAt.getTime() - before > 29 * 24 * 60 * 60 * 1_000);
});

test("bearer credentials and client secrets are stored only as digests", async (t) => {
  const inner = new InMemoryOidcArtifactStore();
  const written: { model: string; id: string; payload: string }[] = [];
  const artifacts: OidcArtifactStore = {
    upsert: async (value) => {
      written.push({
        model: value.model,
        id: value.id,
        payload: JSON.stringify(value.payload),
      });
      await inner.upsert(value);
    },
    update: async (value) => {
      written.push({
        model: value.model,
        id: value.id,
        payload: JSON.stringify(value.payload),
      });
      return inner.update(value);
    },
    find: (model, id) => inner.find(model, id),
    findByUserCode: (model, code) => inner.findByUserCode(model, code),
    findByUid: (model, uid) => inner.findByUid(model, uid),
    consume: (model, id, at) => inner.consume(model, id, at),
    destroy: (model, id) => inner.destroy(model, id),
    revokeByGrantId: (model, grantId) => inner.revokeByGrantId(model, grantId),
  };
  const secret = "s".repeat(64);
  await inner.upsert({
    model: "Client",
    id: "service-client",
    payload: {
      client_id: "service-client",
      client_secret: hashClientSecret(secret),
      token_endpoint_auth_method: "client_secret_basic",
      grant_types: ["client_credentials"],
      response_types: [],
      scope: "app:read",
      service_account_id: "service-builder",
      allowed_resource: MCP,
      managed_by: "identity-management",
    },
  });
  const app = await start(t, artifacts);
  const registered = await register(app, {
    redirect_uris: ["https://client.example/callback"],
    application_type: "web",
  });
  const clientId = String(registered.json().client_id);
  const consent = await reachConsent(
    app,
    authorizationUrl({
      client_id: clientId,
      redirect_uri: "https://client.example/callback",
      scope: "app:read offline_access",
      resource: MCP,
      prompt: "consent",
    }),
  );
  const { code, token } = await finish(
    app,
    consent,
    clientId,
    "https://client.example/callback",
  );
  const refreshToken = token["refresh_token"];
  assert.ok(refreshToken);
  const bearer = written.filter(
    (entry) =>
      entry.model === "AuthorizationCode" || entry.model === "RefreshToken",
  );
  assert.ok(bearer.some((entry) => entry.model === "AuthorizationCode"));
  assert.ok(bearer.some((entry) => entry.model === "RefreshToken"));
  for (const entry of bearer) {
    for (const credential of [code, refreshToken]) {
      assert.notEqual(entry.id, credential);
      assert.equal(entry.payload.includes(credential), false);
    }
  }
  const refreshed = await app.inject({
    method: "POST",
    url: "/identity/token",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: clientId,
      resource: MCP,
    }).toString(),
  });
  assert.equal(refreshed.statusCode, 200, refreshed.body);

  const clientCredentials = (presented: string) =>
    app.inject({
      method: "POST",
      url: "/identity/token",
      headers: {
        authorization: `Basic ${Buffer.from(
          `service-client:${encodeURIComponent(presented)}`,
        ).toString("base64")}`,
        "content-type": "application/x-www-form-urlencoded",
      },
      payload: new URLSearchParams({
        grant_type: "client_credentials",
        resource: MCP,
        scope: "app:read",
      }).toString(),
    });
  const accepted = await clientCredentials(secret);
  assert.equal(accepted.statusCode, 200, accepted.body);
  assert.equal(
    claims(accepted.json().access_token)["sub"],
    "service-builder",
  );
  // What the database holds is not a credential.
  const stolen = await clientCredentials(hashClientSecret(secret));
  assert.equal(stolen.statusCode, 401, stolen.body);
  const wrong = await clientCredentials("t".repeat(64));
  assert.equal(wrong.statusCode, 401, wrong.body);
});

test("legacy refresh tokens rotate in place and successors use hashed storage", async (t) => {
  const artifacts = new InMemoryOidcArtifactStore();
  const app = await start(t, artifacts);
  const registered = await register(app, {
    redirect_uris: ["https://client.example/callback"],
    application_type: "web",
  });
  const clientId = String(registered.json().client_id);
  const consent = await reachConsent(
    app,
    authorizationUrl({
      client_id: clientId,
      redirect_uri: "https://client.example/callback",
      scope: "app:read offline_access",
      resource: MCP,
      prompt: "consent",
    }),
  );
  const { token } = await finish(
    app,
    consent,
    clientId,
    "https://client.example/callback",
  );
  const refreshToken = token["refresh_token"] ?? "";
  // Put the row back the way the previous version stored it.
  const digest = `h1.${createHash("sha256").update(refreshToken).digest("base64url")}`;
  const current = await artifacts.find("RefreshToken", digest);
  assert.ok(current);
  await artifacts.destroy("RefreshToken", digest);
  await artifacts.upsert({
    model: "RefreshToken",
    id: refreshToken,
    payload: { ...current.payload, jti: refreshToken },
    ...(current.expiresAt === undefined ? {} : { expiresAt: current.expiresAt }),
  });

  const refreshed = await app.inject({
    method: "POST",
    url: "/identity/token",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams({
      grant_type: "refresh_token",
      refresh_token: refreshToken,
      client_id: clientId,
      resource: MCP,
    }).toString(),
  });
  assert.equal(refreshed.statusCode, 200, refreshed.body);
  assert.equal(typeof (await artifacts.find("RefreshToken", refreshToken))?.payload.consumed, "number");
  assert.equal(await artifacts.find("RefreshToken", digest), null);
  assert.equal(await artifacts.find("RefreshToken", refreshed.json().refresh_token), null);
});

test("ambiguous legacy token rows are unavailable", async () => {
  const store = new InMemoryOidcArtifactStore();
  const tokens = withHashedTokenIds(store);
  const model = "AuthorizationCode";
  const id = "legacy-code";
  await tokens.upsert({ model, id, payload: { jti: id } });
  await store.upsert({ model, id, payload: { jti: id, consumed: 100 } });
  assert.equal(await tokens.find(model, id), null);
  assert.equal(await tokens.consume(model, id, new Date()), false);
  await tokens.destroy(model, id);
  assert.equal(await tokens.find(model, id), null);
});

test("client metadata documents can be switched off, are size-bounded and failures are cached", async (t) => {
  const disabled = await start(t, new InMemoryOidcArtifactStore(), {
    allowClientMetadataDocuments: false,
    fetch: async () => assert.fail("no outbound request is expected"),
  });
  const discovery = await disabled.inject({
    method: "GET",
    url: "/identity/.well-known/openid-configuration",
  });
  assert.notEqual(
    discovery.json().client_id_metadata_document_supported,
    true,
  );
  const refused = await disabled.inject({
    method: "GET",
    url: authorizationUrl({
      client_id: "https://client.example/client.json",
      redirect_uri: "https://client.example/callback",
      scope: "app:read",
      resource: MCP,
    }),
  });
  assert.equal(refused.statusCode, 400, refused.body);

  const fetched: string[] = [];
  const app = await start(t, new InMemoryOidcArtifactStore(), {
    fetch: async (input) => {
      const url = String(input);
      fetched.push(url);
      if (url.endsWith("/huge.json")) {
        return metadataDocument(url, { client_name: "x".repeat(64 * 1_024) });
      }
      return new Response("missing", { status: 404 });
    },
  });
  for (const name of ["huge.json", "missing.json"]) {
    const clientId = `https://client.example/${name}`;
    for (let attempt = 0; attempt < 3; attempt += 1) {
      const response = await app.inject({
        method: "GET",
        url: authorizationUrl({
          client_id: clientId,
          redirect_uri: "https://client.example/callback",
          scope: "app:read",
          resource: MCP,
        }),
      });
      assert.equal(response.statusCode, 400, response.body);
    }
    assert.equal(
      fetched.filter((url) => url === clientId).length,
      1,
      `${name} is fetched once`,
    );
  }
});

test("forwarding headers cannot change what the provider believes its origin is", async (t) => {
  const app = await start(t, new InMemoryOidcArtifactStore());
  const discovery = await app.inject({
    method: "GET",
    url: "/identity/.well-known/openid-configuration",
    headers: {
      host: "attacker.example",
      "x-forwarded-host": "attacker.example",
      "x-forwarded-proto": "http",
    },
  });
  assert.equal(discovery.statusCode, 200, discovery.body);
  assert.equal(discovery.body.includes("attacker.example"), false);

  const error = await app.inject({
    method: "GET",
    url: "/identity/auth?client_id=<script>alert(1)</script>",
  });
  assert.equal(error.statusCode, 400);
  assert.match(String(error.headers["content-security-policy"]), /default-src 'none'/u);
  assert.equal(error.body.includes("<script>alert"), false);
  assert.equal(error.body.includes("fonts.googleapis.com"), false);
});

const signIn = async (
  app: FastifyInstance,
  cookies: ReturnType<typeof jar>,
  loginUrl: string,
  fields: Record<string, string>,
) => {
  const page = await app.inject({
    method: "GET",
    url: loginUrl,
    headers: { cookie: cookies.header() },
  });
  cookies.take(page.headers["set-cookie"]);
  const response = await app.inject({
    method: "POST",
    url: `${loginUrl}/login`,
    headers: {
      cookie: cookies.header(),
      "content-type": "application/x-www-form-urlencoded",
    },
    payload: new URLSearchParams({
      csrf: csrf(page.body),
      login: "admin@example.test",
      password: "correct-password",
      ...fields,
    }).toString(),
  });
  return { page, response };
};

const beginAuthorization = async (app: FastifyInstance, configuredId?: string) => {
  const clientId = configuredId ?? String((await register(app, {
    redirect_uris: ["https://client.example/callback"],
    application_type: "web",
  })).json().client_id);
  const cookies = jar();
  const first = await app.inject({
    method: "GET",
    url: authorizationUrl({
      client_id: clientId,
      redirect_uri: "https://client.example/callback",
      scope: "app:read",
      resource: MCP,
    }),
  });
  cookies.take(first.headers["set-cookie"]);
  return { cookies, loginUrl: String(first.headers.location) };
};

test("repeated failures throttle an account except in a browser that signed in before", async (t) => {
  let version = 0;
  const events: IdentityOidcAuditEvent[] = [];
  const app = await start(t, new InMemoryOidcArtifactStore(), {
    loginFailureLimit: 3,
    audit: (event) => events.push(event),
  }, {
    authenticatePassword: accounts.authenticatePassword,
    findAccountById: async (id) => {
      const account = await accounts.findAccountById(id);
      return account && { ...account, login: "admin@example.test", authenticationVersion: version };
    },
  });
  // The address limiter is not what is under test here.
  const attempt = async (
    cookies: ReturnType<typeof jar>,
    loginUrl: string,
    password: string,
  ) => (await signIn(app, cookies, loginUrl, { password })).response;

  const owner = await beginAuthorization(app);
  const ownerLogin = await attempt(owner.cookies, owner.loginUrl, "correct-password");
  assert.equal(ownerLogin.statusCode, 303, ownerLogin.body);
  owner.cookies.take(ownerLogin.headers["set-cookie"]);
  assert.match(owner.cookies.header(), /nightmoss_known_device=/u);

  const attacker = await beginAuthorization(app);
  for (let index = 0; index < 3; index += 1) {
    const wrong = await attempt(attacker.cookies, attacker.loginUrl, "guess");
    assert.equal(wrong.statusCode, 401, wrong.body);
  }
  // Even the right password is refused now: no further guesses are evaluated.
  const refused = await attempt(attacker.cookies, attacker.loginUrl, "correct-password");
  assert.equal(refused.statusCode, 429, refused.body);
  assert.ok(
    events.some(
      (event) => event.event === "auth.login" && event.reason === "throttled",
    ),
  );

  // The owner's browser is not locked out by somebody else's guessing.
  const again = await beginAuthorization(app);
  again.cookies.take(
    `nightmoss_known_device=${/nightmoss_known_device=([^;]+)/u.exec(owner.cookies.header())?.[1]}`,
  );
  version++;
  const afterReset = await attempt(again.cookies, again.loginUrl, "correct-password");
  assert.equal(afterReset.statusCode, 429);
  version--;
  const ownerAgain = await attempt(again.cookies, again.loginUrl, "correct-password");
  assert.equal(ownerAgain.statusCode, 303, ownerAgain.body);
});

const brandedClients = ["wiki", "orders"].map((client_id) => ({
  client_id,
  redirect_uris: ["https://client.example/callback"],
  token_endpoint_auth_method: "none" as const,
}));

test("interaction pages isolate operator-assigned branding by client ID", async (t) => {
  const app = await start(t, new InMemoryOidcArtifactStore(), {
    staticClients: brandedClients,
    loginBranding: new Map([
      ["wiki", { accentColor: "#215644", logoPng: Buffer.from("test") }],
      ["orders", { accentColor: "#ffee00" }],
    ]),
  });
  const [wiki, orders, unbranded] = await Promise.all([
    beginAuthorization(app, "wiki"), beginAuthorization(app, "orders"), beginAuthorization(app),
  ]);
  for (const [interaction, color] of [[wiki, "#215644"], [orders, "#ffee00"], [unbranded, undefined]] as const) {
    const { response, page } = await signIn(app, interaction.cookies, interaction.loginUrl, {
      password: "incorrect", client_id: "wiki", accentColor: "#adbeef",
    });
    assert.equal(response.statusCode, 401);
    for (const html of [response, page]) {
      assert.equal(html.body.includes("--primary: #215644"), color === "#215644");
      assert.equal(html.body.includes("--primary: #ffee00"), color === "#ffee00");
      assert.equal(html.body.includes('src="data:image/png;base64,dGVzdA=="'), interaction === wiki);
      assert.equal(String(html.headers["content-security-policy"]).includes("img-src data:"), interaction === wiki);
      assert.ok(!html.body.includes("#adbeef"));
      if (color) assert.ok(html.body.includes(color === "#ffee00" ? "--on-primary: #000" : "--on-primary: #fff"));
    }
  }
  const consent = await reachConsent(app, authorizationUrl({
    client_id: "wiki", redirect_uri: "https://client.example/callback", scope: "openid",
  }));
  assert.match(consent.page.body, /Authorize access/u);
  assert.match(consent.page.body, /--primary: #215644/u);
});

test("an enrolled second factor is required and can be set up during login", async (t) => {
  let authenticationVersion = 0;
  const enrolled = new Set<string>();
  const pending = new Set<string>();
  const started = {
    secret: "JBSWY3DPEHPK3PXP",
    uri: "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP",
    enrollment: "sealed-setup",
  };
  const events: IdentityOidcAuditEvent[] = [];
  const app = await start(t, new InMemoryOidcArtifactStore(), {
    staticClients: brandedClients,
    loginBranding: new Map([["wiki", { accentColor: "#215644" }]]),
    audit: (event) => events.push(event),
    secondFactor: {
      isEnrolled: async (accountId) => enrolled.has(accountId),
      beginEnrollment: async (accountId) => {
        pending.add(accountId);
        return started;
      },
      resumeEnrollment: async (_accountId, _login, enrollment) => {
        assert.equal(enrollment, started.enrollment);
        return started;
      },
      confirmEnrollment: async (accountId, enrollment, code) => {
        assert.equal(enrollment, started.enrollment);
        if (!pending.has(accountId) || code !== "111111") return null;
        enrolled.add(accountId);
        return ["AAAAA-BBBBB"];
      },
      verify: async (accountId, code) =>
        enrolled.has(accountId) && code === "222222",
    },
  }, {
    authenticatePassword: async (login, password) => {
      const account = await accounts.authenticatePassword(login, password);
      return account && { ...account, authenticationVersion };
    },
    findAccountById: async (id) => {
      const account = await accounts.findAccountById(id);
      return account && { ...account, authenticationVersion };
    },
  });
  const post = (cookies: ReturnType<typeof jar>, url: string, html: string, fields: Record<string, string>) =>
    app.inject({
      method: "POST",
      url,
      headers: {
        cookie: cookies.header(),
        "content-type": "application/x-www-form-urlencoded",
      },
      payload: new URLSearchParams({
        csrf: csrf(html),
        ticket: /name="ticket" value="([^"]+)"/u.exec(html)?.[1] ?? "",
        ...fields,
      }).toString(),
    });

  const expired = await beginAuthorization(app, "wiki");
  const oldPassword = await signIn(app, expired.cookies, expired.loginUrl, {});
  authenticationVersion++;
  const stale = await post(expired.cookies, `${expired.loginUrl}/second-factor/choice`, oldPassword.response.body, { choice: "continue" });
  assert.equal(stale.statusCode, 400, stale.body);

  const normal = await beginAuthorization(app, "wiki");
  const prompt = await signIn(app, normal.cookies, normal.loginUrl, {});
  assert.doesNotMatch(prompt.page.body, /name="enroll"|Set up two-step verification/u);
  assert.match(prompt.response.body, /admin@example.test/u);
  const continued = await post(normal.cookies, `${normal.loginUrl}/second-factor/choice`, prompt.response.body, { choice: "continue" });
  assert.equal(continued.statusCode, 303, continued.body);
  assert.equal(pending.size, 0);

  const first = await beginAuthorization(app, "wiki");
  const firstPassword = await signIn(app, first.cookies, first.loginUrl, {});
  const opted = { response: await post(first.cookies, `${first.loginUrl}/second-factor/choice`, firstPassword.response.body, { choice: "enroll" }) };
  assert.equal(opted.response.statusCode, 200, opted.response.body);
  assert.match(opted.response.body, /<span>JBSW<\/span><span>Y3DP<\/span><span>EHPK<\/span><span>3PXP<\/span>/u);
  assert.match(opted.response.body, /<svg class="qr"/u);
  // Nothing can be confirmed before a setup was started in this interaction.
  const early = await post(first.cookies, `${first.loginUrl}/second-factor/enroll`, firstPassword.response.body, { code: "111111" });
  assert.equal(early.statusCode, 400, early.body);
  const wrongSetup = await post(first.cookies, `${first.loginUrl}/second-factor/enroll`, opted.response.body, { code: "000000" });
  assert.equal(wrongSetup.statusCode, 401, wrongSetup.body);
  assert.match(wrongSetup.body, /<svg class="qr"/u);
  const setup = await post(first.cookies, `${first.loginUrl}/second-factor/enroll`, opted.response.body, { code: "111111" });
  assert.equal(setup.statusCode, 200, setup.body);
  assert.match(setup.body, /AAAAA-BBBBB/u);
  for (const page of [prompt.response, opted.response, wrongSetup, setup]) assert.match(page.body, /--primary: #215644/u);
  // The password-step ticket is not accepted where full verification is needed.
  const skipped = await post(first.cookies, `${first.loginUrl}/second-factor/continue`, opted.response.body, {});
  assert.equal(skipped.statusCode, 400, skipped.body);
  const done = await post(first.cookies, `${first.loginUrl}/second-factor/continue`, setup.body, {});
  assert.equal(done.statusCode, 303, done.body);

  // From now on the password alone does not complete a login.
  const second = await beginAuthorization(app, "wiki");
  const password = await signIn(app, second.cookies, second.loginUrl, {});
  assert.equal(password.response.statusCode, 200, password.response.body);
  assert.match(password.response.body, /Two-step verification/u);
  assert.equal(password.response.headers.location, undefined);
  const cannotSkip = await post(second.cookies, `${second.loginUrl}/second-factor/choice`, password.response.body, { choice: "continue" });
  assert.equal(cannotSkip.statusCode, 400);
  // A ticket from another interaction is useless here.
  const foreign = await post(second.cookies, `${second.loginUrl}/second-factor`, opted.response.body, { code: "222222" });
  assert.notEqual(foreign.statusCode, 303);
  const wrong = await post(second.cookies, `${second.loginUrl}/second-factor`, password.response.body, { code: "999999" });
  assert.match(wrong.body, /--primary: #215644/u);
  assert.equal(wrong.statusCode, 401, wrong.body);
  assert.ok(
    events.some(
      (event) =>
        event.event === "auth.login" &&
        event.reason === "invalid_second_factor",
    ),
  );
  const right = await post(second.cookies, `${second.loginUrl}/second-factor`, password.response.body, { code: "222222" });
  assert.equal(right.statusCode, 303, right.body);

  // Five wrong codes block the second step for the account.
  const third = await beginAuthorization(app, "wiki");
  const again = await signIn(app, third.cookies, third.loginUrl, {});
  for (let index = 0; index < 5; index += 1) {
    const guess = await post(third.cookies, `${third.loginUrl}/second-factor`, again.response.body, { code: "123456" });
    assert.equal(guess.statusCode, 401, guess.body);
  }
  const blocked = await post(third.cookies, `${third.loginUrl}/second-factor`, again.response.body, { code: "222222" });
  assert.equal(blocked.statusCode, 429, blocked.body);
});

test("a required second factor forces enrolment", async (t) => {
  const app = await start(t, new InMemoryOidcArtifactStore(), {
    requireSecondFactor: true,
    secondFactor: {
      isEnrolled: async () => false,
      beginEnrollment: async () => ({ secret: "JBSWY3DPEHPK3PXP", uri: "otpauth://totp/x", enrollment: "sealed-setup" }),
      resumeEnrollment: async () => assert.fail("not expected"),
      confirmEnrollment: async () => null,
      verify: async () => false,
    },
  });
  const flow = await beginAuthorization(app);
  const result = await signIn(app, flow.cookies, flow.loginUrl, {});
  assert.doesNotMatch(result.page.body, /name="enroll"/u);
  assert.equal(result.response.statusCode, 200, result.response.body);
  assert.match(result.response.body, /requires a second sign-in step/u);
  assert.throws(
    () =>
      createIdentityOidcRuntime(
        accounts,
        new InMemoryOidcArtifactStore(),
        options({ requireSecondFactor: true }),
      ),
    /needs a secondFactor implementation/u,
  );
});

test("access tokens carry the account's authentication version", async (t) => {
  const app = Fastify({ logger: false });
  await createIdentityOidcRuntime(
    {
      authenticatePassword: async (login, password) => {
        const account = await accounts.authenticatePassword(login, password);
        return account && { ...account, authenticationVersion: 7 };
      },
      findAccountById: async (id) => {
        const account = await accounts.findAccountById(id);
        return account === null ? null : { ...account, authenticationVersion: 7 };
      },
    },
    new InMemoryOidcArtifactStore(),
    options(),
  ).registerHttp(app);
  t.after(() => app.close());
  const registered = await register(app, {
    redirect_uris: ["https://client.example/callback"],
    application_type: "web",
  });
  const clientId = String(registered.json().client_id);
  const consent = await reachConsent(
    app,
    authorizationUrl({
      client_id: clientId,
      redirect_uri: "https://client.example/callback",
      scope: "app:read",
      resource: MCP,
    }),
  );
  const { token } = await finish(app, consent, clientId, "https://client.example/callback");
  assert.equal(claims(token["access_token"] ?? "")["auth_ver"], 7);
});

test("self-registered native redirects need a reverse-domain or allowed scheme", async (t) => {
  const app = await start(t, new InMemoryOidcArtifactStore(), {
    nativeRedirectSchemes: ["cursor"],
  });
  for (const [uri, status] of [
    ["cursor://anysphere.cursor-mcp/oauth/callback", 201],
    ["com.example.app:/oauth/callback", 201],
    ["vscode://github.copilot-chat/callback", 400],
    ["ms-settings://callback", 400],
    ["tel://callback", 400],
  ] as const) {
    const response = await register(app, { redirect_uris: [uri] });
    assert.equal(response.statusCode, status, `${uri}: ${response.body}`);
  }
});

test("a stored token digest is not accepted as the token", async () => {
  const { withHashedTokenIds } = await import("../src/secrets.js");
  const inner = new InMemoryOidcArtifactStore();
  const store = withHashedTokenIds(inner);
  await store.upsert({
    model: "RefreshToken",
    id: "raw-token",
    payload: { jti: "raw-token", grantId: "g" },
  });
  const digest = `h1.${createHash("sha256").update("raw-token").digest("base64url")}`;
  assert.notEqual(await inner.find("RefreshToken", digest), null);
  assert.notEqual(await store.find("RefreshToken", "raw-token"), null);
  // What a database reader sees must not open the door.
  assert.equal(await store.find("RefreshToken", digest), null);
  assert.notEqual(await inner.find("RefreshToken", digest), null);
});

test("parallel sign-in attempts share one failure budget", async (t) => {
  let checked = 0;
  const app = await start(t, new InMemoryOidcArtifactStore(), { loginFailureLimit: 3 }, {
    authenticatePassword: async () => {
      checked += 1;
      await new Promise((resolve) => setTimeout(resolve, 20));
      return null;
    },
    findAccountById: accounts.findAccountById,
  });
  const flows = [];
  for (let index = 0; index < 8; index += 1) flows.push(await beginAuthorization(app));
  const statuses = (await Promise.all(flows.map(({ cookies, loginUrl }) =>
    signIn(app, cookies, loginUrl, { password: "guess" })))).map(({ response }) => response.statusCode);
  assert.equal(checked, 3);
  assert.deepEqual(statuses.sort(), [401, 401, 401, 429, 429, 429, 429, 429]);
});

test("a failing password check does not use up the failure budget", async (t) => {
  let broken = true;
  const app = await start(t, new InMemoryOidcArtifactStore(), { loginFailureLimit: 3 }, {
    authenticatePassword: async (login, password) => {
      if (broken) throw new Error("storage is unavailable");
      return accounts.authenticatePassword(login, password);
    },
    findAccountById: accounts.findAccountById,
  });
  const { cookies, loginUrl } = await beginAuthorization(app);
  for (let index = 0; index < 3; index += 1)
    assert.equal((await signIn(app, cookies, loginUrl, {})).response.statusCode, 500);
  broken = false;
  assert.equal((await signIn(app, cookies, loginUrl, {})).response.statusCode, 303);
});

test("parallel second-factor codes share one failure budget", async (t) => {
  let checked = 0;
  let broken = false;
  const app = await start(t, new InMemoryOidcArtifactStore(), {
    secondFactor: {
      isEnrolled: async () => true,
      beginEnrollment: async () => assert.fail("not expected"),
      resumeEnrollment: async () => assert.fail("not expected"),
      confirmEnrollment: async () => null,
      verify: async () => {
        if (broken) throw new Error("storage is unavailable");
        checked += 1;
        await new Promise((resolve) => setTimeout(resolve, 20));
        return false;
      },
    },
  });
  const { cookies, loginUrl } = await beginAuthorization(app);
  const { response } = await signIn(app, cookies, loginUrl, {});
  const guess = () => app.inject({
    method: "POST",
    url: `${loginUrl}/second-factor`,
    headers: { cookie: cookies.header(), "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams({
      csrf: csrf(response.body),
      ticket: /name="ticket" value="([^"]+)"/u.exec(response.body)?.[1] ?? "",
      code: "123456",
    }).toString(),
  });
  broken = true;
  assert.equal((await guess()).statusCode, 500);
  broken = false;
  const statuses = (await Promise.all(Array.from({ length: 8 }, guess))).map(({ statusCode }) => statusCode);
  assert.equal(checked, 5);
  assert.deepEqual(statuses.sort(), [401, 401, 401, 401, 401, 429, 429, 429]);
});

test("a sign-in that cannot continue answers with a page that says how to go on", async (t) => {
  const app = await start(t, new InMemoryOidcArtifactStore());
  const readable = (response: Awaited<ReturnType<FastifyInstance["inject"]>>, status: number) => {
    assert.equal(response.statusCode, status, response.body);
    assert.match(String(response.headers["content-type"]), /^text\/html/u);
    assert.match(String(response.headers["content-security-policy"]), /default-src 'none'/u);
    assert.match(response.body, /return to the application and sign in again/iu);
  };
  const { cookies, loginUrl } = await beginAuthorization(app);
  readable(await app.inject({ url: loginUrl }), 400);
  readable(await app.inject({ url: `${loginUrl}/abort` }), 400);
  const post = (step: string, fields: Record<string, string>) => app.inject({
    method: "POST",
    url: loginUrl + step,
    headers: { cookie: cookies.header(), "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams(fields).toString(),
  });
  for (const step of ["/login", "/second-factor", "/confirm"]) {
    const stale = await post(step, { csrf: "stale" });
    readable(stale, 403);
    assert.ok(stale.body.includes(`href="${loginUrl}"`), stale.body);
  }
  const page = await app.inject({ url: loginUrl, headers: { cookie: cookies.header() } });
  cookies.take(page.headers["set-cookie"]);
  readable(await post("/confirm", { csrf: csrf(page.body) }), 400);
  readable(await post("/second-factor", { csrf: csrf(page.body) }), 400);
  let limited = await post("/login", { csrf: "stale" });
  for (let index = 0; index < 12 && limited.statusCode !== 429; index += 1)
    limited = await post("/login", { csrf: "stale" });
  readable(limited, 429);
});

const DAY_MS = 24 * 60 * 60 * 1_000;

/** Connects a self-registered client at day 0 of a clock the test moves. */
const connect = async (
  t: TestContext,
  extra: Partial<IdentityOidcOptions> = {},
) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.parse("2030-01-01T00:00:00Z") });
  const connectedAt = Date.now();
  const artifacts = new InMemoryOidcArtifactStore();
  const app = await start(t, artifacts, {
    refreshTokenTtlSeconds: 30 * 24 * 60 * 60,
    ...extra,
  });
  const redirectUri = "https://client.example/callback";
  const registered = await register(app, {
    redirect_uris: [redirectUri],
    application_type: "web",
  });
  const clientId = String(registered.json().client_id);
  const consent = await reachConsent(
    app,
    authorizationUrl({
      client_id: clientId,
      redirect_uri: redirectUri,
      scope: "app:read offline_access",
      resource: MCP,
      prompt: "consent",
    }),
  );
  const { token } = await finish(app, consent, clientId, redirectUri);
  let refreshToken = token["refresh_token"] ?? "";
  const post = (path: string, values: Record<string, string>) =>
    app.inject({
      method: "POST",
      url: `/identity/${path}`,
      headers: { "content-type": "application/x-www-form-urlencoded" },
      payload: new URLSearchParams({ client_id: clientId, ...values }).toString(),
    });
  const stored = await artifacts.find(
    "RefreshToken",
    `h1.${createHash("sha256").update(refreshToken).digest("base64url")}`,
  );
  assert.ok(stored);
  return {
    artifacts,
    clientId,
    grantId: String(stored.payload.grantId),
    async refreshOnDay(day: number) {
      t.mock.timers.setTime(connectedAt + day * DAY_MS);
      const response = await post("token", {
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        resource: MCP,
      });
      if (response.statusCode === 200)
        refreshToken = String(response.json().refresh_token);
      return response;
    },
    revoke: () => post("token/revocation", { token: refreshToken }),
  };
};

test("a connection in use lasts until one year after consent", async (t) => {
  const connection = await connect(t);
  for (let day = 20; day <= 360; day += 20) {
    const refreshed = await connection.refreshOnDay(day);
    assert.equal(refreshed.statusCode, 200, `day ${day}: ${refreshed.body}`);
  }
  assert.equal((await connection.refreshOnDay(364.9)).statusCode, 200);
  const ended = await connection.refreshOnDay(365.1);
  assert.equal(ended.statusCode, 400, ended.body);
  assert.equal(ended.json().error, "invalid_grant");
});

test("a connection ends after the refresh token lifetime without use", async (t) => {
  const connection = await connect(t);
  assert.equal((await connection.refreshOnDay(20)).statusCode, 200);
  assert.equal((await connection.refreshOnDay(49.9)).statusCode, 200);
  const ended = await connection.refreshOnDay(80);
  assert.equal(ended.statusCode, 400, ended.body);
  assert.equal(ended.json().error, "invalid_grant");
});

test("a self-registered client outlives its refresh token", async (t) => {
  const connection = await connect(t);
  // Too soon after the sign-in for the client to be renewed again.
  assert.equal((await connection.refreshOnDay(0.9)).statusCode, 200);
  const refreshed = await connection.refreshOnDay(30.8);
  assert.equal(refreshed.statusCode, 200, refreshed.body);
  // The client is still known when the token has run out.
  const ended = await connection.refreshOnDay(60.9);
  assert.equal(ended.json().error, "invalid_grant", ended.body);
});

test("revoking a long-lived connection removes its grant", async (t) => {
  const connection = await connect(t);
  for (const day of [20, 40])
    assert.equal((await connection.refreshOnDay(day)).statusCode, 200);
  assert.ok(await connection.artifacts.find("Grant", connection.grantId));
  assert.equal((await connection.revoke()).statusCode, 200);
  assert.equal(await connection.artifacts.find("Grant", connection.grantId), null);
  assert.equal((await connection.refreshOnDay(41)).json().error, "invalid_grant");
});

test("the maximum connection lifetime is configurable but not below the refresh token's", async (t) => {
  const connection = await connect(t, { grantTtlSeconds: 40 * 24 * 60 * 60 });
  assert.equal((await connection.refreshOnDay(20)).statusCode, 200);
  assert.equal((await connection.refreshOnDay(39)).statusCode, 200);
  assert.equal((await connection.refreshOnDay(41)).json().error, "invalid_grant");

  for (const grantTtlSeconds of [15 * 60 - 1, 3_600.5, Number.NaN])
    assert.throws(
      () =>
        createIdentityOidcRuntime(
          accounts,
          new InMemoryOidcArtifactStore(),
          options({ grantTtlSeconds }),
        ),
      /grantTtlSeconds/u,
    );
});
