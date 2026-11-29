import assert from "node:assert/strict";
import {
  createHash,
} from "node:crypto";
import { test } from "node:test";
import Fastify from "fastify";
import {
  createIdentityOidcRuntime,
  generateDevelopmentJwks,
  InMemoryOidcArtifactStore,
  registerPublicClient,
  type IdentityAccountDirectory,
  type IdentityLoginAuditEvent,
} from "../src/index.js";

const accounts: IdentityAccountDirectory = {
  async authenticatePassword(login, password) {
    return login === "editor@example.test" && password === "correct-password"
      ? {
          id: "user-editor",
          login,
          displayName: "Editor",
          status: "active",
        }
      : null;
  },
  async findAccountById(id) {
    return id === "user-editor" || id === "service-builder"
      ? {
          id,
          login:
            id === "user-editor" ? "editor@example.test" : "service-builder",
          displayName: id === "user-editor" ? "Editor" : "Build service",
          status: "active",
        }
      : null;
  },
};

const runtimeOptions = () => ({
  issuer: "http://localhost:3000/identity",
  jwks: generateDevelopmentJwks(),
  cookieKeys: ["a".repeat(48), "b".repeat(48)],
  interactionCsrfKey: "c".repeat(48),
  resources: [
    {
      resource: "http://localhost:3000/mcp",
      audience: "app-mcp",
      scopes: ["app:read", "app:write"],
      dynamicClientScopes: ["app:read", "app:write"],
    },
    {
      resource: "http://localhost:3000/management",
      audience: "app-management",
      scopes: ["app:read", "app:write", "app:admin"],
    },
  ],
  accessTokenTtlSeconds: 60,
  refreshTokenTtlSeconds: 15 * 60,
  refreshTokenRetryGraceSeconds: 60,
});

const updateCookies = (
  jar: Map<string, string>,
  setCookie: string | readonly string[] | undefined,
): void => {
  for (const header of setCookie === undefined
    ? []
    : Array.isArray(setCookie)
      ? setCookie
      : [setCookie]) {
    const pair = header.split(";", 1)[0];
    const separator = pair?.indexOf("=") ?? -1;
    if (pair !== undefined && separator > 0) {
      jar.set(pair.slice(0, separator), pair.slice(separator + 1));
    }
  }
};

const cookieHeader = (jar: ReadonlyMap<string, string>): string =>
  [...jar].map(([name, value]) => `${name}=${value}`).join("; ");

const csrfFromHtml = (html: string): string => {
  const value = /name="csrf" value="([^"]+)"/u.exec(html)?.[1];
  assert.ok(value, "interaction page contains a CSRF token");
  return value;
};

const compactSegment = (
  token: string,
  index: number,
): Record<string, unknown> => {
  const segment = token.split(".")[index];
  assert.ok(segment, "access token is a compact JWT");
  return JSON.parse(
    Buffer.from(segment, "base64url").toString("utf8"),
  ) as Record<string, unknown>;
};

test("bounds the refresh-token retry recovery window", () => {
  assert.throws(
    () =>
      createIdentityOidcRuntime(
        accounts,
        new InMemoryOidcArtifactStore(),
        { ...runtimeOptions(), refreshTokenRetryGraceSeconds: 301 },
      ),
    /refreshTokenRetryGraceSeconds must be an integer from 0 to 300/u,
  );
});

test("restricted DCR persists public clients and rejects confidential metadata", async () => {
  const artifacts = new InMemoryOidcArtifactStore();
  const registered = await registerPublicClient(
    artifacts,
    {
      client_name: "Test coding agent",
      redirect_uris: ["http://127.0.0.1:4567/callback"],
      grant_types: ["authorization_code", "refresh_token"],
      response_types: ["code"],
      token_endpoint_auth_method: "none",
      scope: "app:read",
      software_id: "nightmoss-test-client",
      software_version: "1.0.0",
    },
    new Set(["app:read", "app:write"]),
  );

  assert.equal(registered.client_name, "Test coding agent");
  assert.equal(registered.token_endpoint_auth_method, "none");
  assert.equal(registered.software_id, "nightmoss-test-client");
  assert.equal(registered.software_version, "1.0.0");
  assert.equal(typeof registered.client_id, "string");
  assert.notEqual(
    await artifacts.find("Client", String(registered.client_id)),
    null,
  );

  await assert.rejects(
    registerPublicClient(
      artifacts,
      {
        client_name: "Bad client",
        client_secret: "must-not-be-accepted",
        redirect_uris: ["https://client.example/callback"],
      },
      new Set(["app:read"]),
    ),
    /Unsupported client metadata/u,
  );
  await assert.rejects(
    registerPublicClient(
      artifacts,
      {
        redirect_uris: ["http://attacker.example/callback"],
      },
      new Set(["app:read"]),
    ),
    /Redirect URIs must be HTTPS/u,
  );
  await assert.rejects(
    registerPublicClient(
      artifacts,
      {
        application_type: "web",
        redirect_uris: ["http://127.0.0.1:4567/callback"],
      },
      new Set(["app:read"]),
    ),
    /Redirect URIs must be HTTPS/u,
  );
});

test("restricted DCR keeps post-logout redirects on a registered redirect origin", async () => {
  const artifacts = new InMemoryOidcArtifactStore();
  const scopes = new Set(["app:read"]);
  const registered = await registerPublicClient(
    artifacts,
    {
      redirect_uris: ["http://127.0.0.1:4567/bff/callback"],
      post_logout_redirect_uris: ["http://127.0.0.1:4567/ui/"],
    },
    scopes,
  );
  assert.deepEqual(registered.post_logout_redirect_uris, ["http://127.0.0.1:4567/ui/"]);
  for (const [redirect, postLogout] of [
    ["http://127.0.0.1:4567/bff/callback", "http://127.0.0.1:9999/ui/"],
    ["https://client.example/callback", "https://attacker.example/"],
    ["com.example.app:/callback", "evil.example.app:/landing"],
  ] as const) {
    await assert.rejects(
      registerPublicClient(
        artifacts,
        { redirect_uris: [redirect], post_logout_redirect_uris: [postLogout] },
        scopes,
      ),
      /post_logout_redirect_uris must share an origin/u,
    );
  }
  await assert.rejects(
    registerPublicClient(
      artifacts,
      {
        redirect_uris: ["https://client.example/callback"],
        post_logout_redirect_uris: ["http://client.example/"],
      },
      scopes,
    ),
    /Redirect URIs must be HTTPS/u,
  );
});

test("accepts the pinned coding-agent DCR callback profiles", async () => {
  const profiles = [
    {
      name: "Codex 0.144.6",
      redirect_uris: ["http://127.0.0.1:1455/callback"],
    },
    {
      name: "mcp-remote 0.1.38",
      redirect_uris: ["http://127.0.0.1:1455/oauth/callback"],
      software_id: "2e6dc280-f3c3-4e01-99a7-8181dbd1d23d",
      software_version: "0.1.38",
    },
    {
      name: "Claude Code 2.1.218",
      redirect_uris: ["http://localhost:1456/callback"],
    },
    {
      name: "VS Code 1.129.0",
      redirect_uris: [
        "http://127.0.0.1:1457/callback",
        "vscode://github.copilot-chat/mcp/oauth/callback",
      ],
    },
    {
      name: "Gemini CLI 0.43.0",
      redirect_uris: ["http://localhost:1458/oauth/callback"],
    },
    {
      name: "Cursor 3.11",
      redirect_uris: [
        "http://localhost:1459/callback",
        "cursor://anysphere.cursor-mcp/oauth/callback",
      ],
    },
  ] as const;
  const artifacts = new InMemoryOidcArtifactStore();

  for (const profile of profiles) {
    const result = await registerPublicClient(
      artifacts,
      {
        client_name: profile.name,
        application_type: "native",
        redirect_uris: profile.redirect_uris,
        grant_types: ["authorization_code", "refresh_token"],
        response_types: ["code"],
        token_endpoint_auth_method: "none",
        scope: "app:read",
        ...(profile.name === "mcp-remote 0.1.38"
          ? {
              software_id: profile.software_id,
              software_version: profile.software_version,
            }
          : {}),
      },
      new Set(["app:read"]),
    );
    assert.equal(result.client_name, profile.name);
  }
});

test("publishes CIMD, DCR and PKCE metadata through both issuer discovery forms", async (t) => {
  const app = Fastify({ logger: false });
  const runtime = createIdentityOidcRuntime(
    accounts,
    new InMemoryOidcArtifactStore(),
    runtimeOptions(),
  );
  await runtime.registerHttp(app);
  t.after(() => app.close());

  for (const url of [
    "/identity/.well-known/openid-configuration",
    "/.well-known/openid-configuration/identity",
  ]) {
    const response = await app.inject({
      method: "GET",
      url,
      headers: { host: "localhost:3000" },
    });
    assert.equal(response.statusCode, 200, response.body);
    const metadata = response.json();
    assert.equal(metadata.issuer, "http://localhost:3000/identity");
    assert.equal(metadata.client_id_metadata_document_supported, true);
    assert.equal(
      metadata.registration_endpoint,
      "http://localhost:3000/identity/reg",
    );
    assert.equal(
      metadata.authorization_endpoint,
      "http://localhost:3000/identity/auth",
    );
    assert.equal(
      metadata.token_endpoint,
      "http://localhost:3000/identity/token",
    );
    assert.equal(metadata.jwks_uri, "http://localhost:3000/identity/jwks");
    assert.deepEqual(metadata.code_challenge_methods_supported, ["S256"]);
    assert.ok(metadata.grant_types_supported.includes("refresh_token"));
    assert.ok(metadata.scopes_supported.includes("offline_access"));
    assert.ok(metadata.token_endpoint_auth_methods_supported.includes("none"));
    assert.equal(
      metadata.token_endpoint_auth_methods_supported.includes("private_key_jwt"),
      false,
    );
  }
});

test("Fastify DCR route creates a client accepted by the authorization endpoint", async (t) => {
  const app = Fastify({ logger: false });
  const runtime = createIdentityOidcRuntime(
    accounts,
    new InMemoryOidcArtifactStore(),
    runtimeOptions(),
  );
  await runtime.registerHttp(app);
  t.after(() => app.close());

  const registration = await app.inject({
    method: "POST",
    url: "/identity/reg",
    payload: {
      client_name: "Integration client",
      redirect_uris: ["http://127.0.0.1:3456/callback"],
      token_endpoint_auth_method: "none",
      scope: "app:read",
    },
  });
  assert.equal(registration.statusCode, 201, registration.body);
  assert.deepEqual(registration.json().grant_types, [
    "authorization_code",
    "refresh_token",
  ]);
  const clientId = registration.json().client_id;
  assert.equal(typeof clientId, "string");
  assert.equal(registration.headers["cache-control"], "no-store");

  const query = new URLSearchParams({
    client_id: clientId,
    redirect_uri: "http://127.0.0.1:3456/callback",
    response_type: "code",
    scope: "app:read",
    resource: "http://localhost:3000/mcp",
    code_challenge: "x".repeat(43),
    code_challenge_method: "S256",
    state: "test-state",
  });
  const authorization = await app.inject({
    method: "GET",
    url: `/identity/auth?${query.toString()}`,
  });
  assert.ok(
    authorization.statusCode === 302 || authorization.statusCode === 303,
    authorization.body,
  );
  assert.match(
    String(authorization.headers.location),
    /^\/identity\/interaction\//u,
  );
});

test("pre-registered and CIMD clients are accepted without a DCR write", async (t) => {
  const publicCimdClientId = "https://agents.example/oauth/public-client.json";
  const signedCimdClientId = "https://agents.example/oauth/signed-client.json";
  const app = Fastify({ logger: false });
  const runtime = createIdentityOidcRuntime(
    accounts,
    new InMemoryOidcArtifactStore(),
    {
      ...runtimeOptions(),
      staticClients: [
        {
          client_id: "pre-registered-agent",
          client_name: "Pre-registered agent",
          redirect_uris: ["http://127.0.0.1:4567/callback"],
          grant_types: ["authorization_code"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        },
      ],
      fetch: async (input) => {
        const clientId = String(input);
        assert.ok(
          clientId === publicCimdClientId || clientId === signedCimdClientId,
        );
        const signed = clientId === signedCimdClientId;
        return new Response(
          JSON.stringify({
            client_id: clientId,
            client_name: signed
              ? "Signed CIMD coding agent"
              : "Public CIMD coding agent",
            redirect_uris: [
              signed
                ? "https://chatgpt.example/oauth/callback"
                : "http://127.0.0.1:4568/callback",
            ],
            grant_types: ["authorization_code", "refresh_token"],
            response_types: ["code"],
            token_endpoint_auth_method: signed ? "private_key_jwt" : "none",
            ...(signed
              ? {
                  token_endpoint_auth_methods_supported: [
                    "none",
                    "private_key_jwt",
                  ],
                  token_endpoint_auth_signing_alg: "RS256",
                  jwks_uri: "https://agents.example/oauth/jwks.json",
                }
              : {}),
          }),
          {
            status: 200,
            headers: {
              "content-type": "application/json",
              "cache-control": "max-age=300",
            },
          },
        );
      },
    },
  );
  await runtime.registerHttp(app);
  t.after(() => app.close());

  for (const [clientId, redirectUri] of [
    ["pre-registered-agent", "http://127.0.0.1:4567/callback"],
    [publicCimdClientId, "http://127.0.0.1:4568/callback"],
    [signedCimdClientId, "https://chatgpt.example/oauth/callback"],
  ] as const) {
    const query = new URLSearchParams({
      client_id: clientId,
      redirect_uri: redirectUri,
      response_type: "code",
      scope: "app:read",
      resource: "http://localhost:3000/mcp",
      code_challenge: "x".repeat(43),
      code_challenge_method: "S256",
      state: "registration-test",
    });
    const response = await app.inject({
      method: "GET",
      url: `/identity/auth?${query.toString()}`,
    });
    assert.equal(response.statusCode, 303, response.body);
    assert.match(
      String(response.headers.location),
      /^\/identity\/interaction\//u,
    );
  }
});

test("confidential service clients receive exact-resource tokens without a browser", async (t) => {
  const app = Fastify({ logger: false });
  const artifacts = new InMemoryOidcArtifactStore();
  const runtime = createIdentityOidcRuntime(accounts, artifacts, runtimeOptions());
  await artifacts.upsert({
    model: "Client",
    id: "service-client",
    payload: {
      client_id: "service-client",
      client_secret: "s".repeat(64),
      client_name: "Build service",
      token_endpoint_auth_method: "client_secret_basic",
      grant_types: ["client_credentials"],
      response_types: [],
      scope: "app:read",
      service_account_id: "service-builder",
      allowed_resource: "http://localhost:3000/mcp",
      managed_by: "identity-management",
    },
  });
  await runtime.registerHttp(app);
  t.after(() => app.close());

  const token = await app.inject({
    method: "POST",
    url: "/identity/token",
    headers: {
      authorization: `Basic ${Buffer.from(
        `service-client:${"s".repeat(64)}`,
      ).toString("base64")}`,
      "content-type": "application/x-www-form-urlencoded",
    },
    payload: new URLSearchParams({
      grant_type: "client_credentials",
      resource: "http://localhost:3000/mcp",
      scope: "app:read",
    }).toString(),
  });
  assert.equal(token.statusCode, 200, token.body);
  const payload = compactSegment(token.json().access_token, 1);
  assert.equal(payload.sub, "service-builder");
  assert.equal(payload.client_id, "service-client");
  assert.equal(payload.aud, "app-mcp");
  assert.equal(payload.token_use, "access");

  const wrongResource = await app.inject({
    method: "POST",
    url: "/identity/token",
    headers: {
      authorization: `Basic ${Buffer.from(
        `service-client:${"s".repeat(64)}`,
      ).toString("base64")}`,
      "content-type": "application/x-www-form-urlencoded",
    },
    payload: new URLSearchParams({
      grant_type: "client_credentials",
      resource: "http://localhost:3000/management",
      scope: "app:read",
    }).toString(),
  });
  assert.equal(wrongResource.statusCode, 400, wrongResource.body);
  assert.equal(wrongResource.json().error, "invalid_target");
});

test("ChatGPT CIMD choices use public PKCE and rotate resource tokens", async (t) => {
  const app = Fastify({ logger: false });
  const loginAudits: IdentityLoginAuditEvent[] = [];
  const issuer = "https://id.example.test/identity";
  const resource = "https://id.example.test/mcp";
  const clientId = "https://chatgpt.example/oauth/client.json";
  const redirectUri = "https://chatgpt.example/connector/oauth/callback";
  const jwksUri = "https://chatgpt.example/oauth/jwks.json";
  const runtime = createIdentityOidcRuntime(
    accounts,
    new InMemoryOidcArtifactStore(),
    {
      ...runtimeOptions(),
      issuer,
      secureCookies: false,
      audit: (event) => {
        if (event.event === "auth.login") loginAudits.push(event);
      },
      resources: [
        {
          resource,
          audience: "app-mcp",
          scopes: ["app:read", "app:write"],
          dynamicClientScopes: ["app:read", "app:write"],
        },
      ],
      fetch: async (input) => {
        const url = String(input);
        if (url === clientId) {
          return new Response(
            JSON.stringify({
              client_id: clientId,
              client_name: "ChatGPT-compatible client",
              redirect_uris: [redirectUri],
              grant_types: ["authorization_code", "refresh_token"],
              response_types: ["code"],
              token_endpoint_auth_method: "private_key_jwt",
              token_endpoint_auth_methods_supported: [
                "none",
                "private_key_jwt",
              ],
              token_endpoint_auth_signing_alg: "RS256",
              jwks_uri: jwksUri,
            }),
            {
              status: 200,
              headers: {
                "content-type": "application/json",
                "cache-control": "max-age=300",
              },
            },
          );
        }
        assert.fail(`Unexpected OAuth fetch: ${url}`);
      },
    },
  );
  await runtime.registerHttp(app);
  t.after(() => app.close());

  const verifier = "v".repeat(64);
  const challenge = createHash("sha256").update(verifier).digest("base64url");
  const authorizationQuery = new URLSearchParams({
    client_id: clientId,
    redirect_uri: redirectUri,
    response_type: "code",
    prompt: "consent",
    scope: "openid app:read app:write",
    resource,
    code_challenge: challenge,
    code_challenge_method: "S256",
    state: "integration-state",
  });
  const cookies = new Map<string, string>();

  const authorization = await app.inject({
    method: "GET",
    url: `/identity/auth?${authorizationQuery.toString()}`,
  });
  updateCookies(cookies, authorization.headers["set-cookie"]);
  assert.equal(authorization.statusCode, 303, authorization.body);
  const loginLocation = String(authorization.headers.location);

  const loginPage = await app.inject({
    method: "GET",
    url: loginLocation,
    headers: { cookie: cookieHeader(cookies) },
  });
  updateCookies(cookies, loginPage.headers["set-cookie"]);
  assert.equal(loginPage.statusCode, 200, loginPage.body);
  const loginUid = /\/interaction\/([^/]+)$/u.exec(loginLocation)?.[1];
  assert.ok(loginUid);

  const login = await app.inject({
    method: "POST",
    url: `/identity/interaction/${loginUid}/login`,
    headers: {
      cookie: cookieHeader(cookies),
      "content-type": "application/x-www-form-urlencoded",
      "user-agent": "ExampleBrowser/1.0",
    },
    payload: new URLSearchParams({
      csrf: csrfFromHtml(loginPage.body),
      login: "editor@example.test",
      password: "correct-password",
    }).toString(),
  });
  updateCookies(cookies, login.headers["set-cookie"]);
  assert.equal(login.statusCode, 303, login.body);
  assert.equal(loginAudits.length, 1);
  assert.equal(loginAudits[0]?.event, "auth.login");
  assert.equal(loginAudits[0]?.outcome, "success");
  assert.equal(loginAudits[0]?.actorId, "user-editor");
  assert.equal(loginAudits[0]?.userAgent, "ExampleBrowser/1.0");
  assert.equal(JSON.stringify(loginAudits).includes("editor@example.test"), false);
  assert.equal(JSON.stringify(loginAudits).includes("correct-password"), false);

  const consentRedirect = await app.inject({
    method: "GET",
    url: String(login.headers.location),
    headers: { cookie: cookieHeader(cookies) },
  });
  updateCookies(cookies, consentRedirect.headers["set-cookie"]);
  assert.equal(consentRedirect.statusCode, 303, consentRedirect.body);
  const consentLocation = String(consentRedirect.headers.location);

  const consentPage = await app.inject({
    method: "GET",
    url: consentLocation,
    headers: { cookie: cookieHeader(cookies) },
  });
  updateCookies(cookies, consentPage.headers["set-cookie"]);
  assert.equal(consentPage.statusCode, 200, consentPage.body);
  assert.match(
    consentPage.headers["content-security-policy"] ?? "",
    /form-action https:\/\/id\.example\.test https:\/\/chatgpt\.example/u,
  );
  const consentUid = /\/interaction\/([^/]+)$/u.exec(consentLocation)?.[1];
  assert.ok(consentUid);

  const consent = await app.inject({
    method: "POST",
    url: `/identity/interaction/${consentUid}/confirm`,
    headers: {
      cookie: cookieHeader(cookies),
      "content-type": "application/x-www-form-urlencoded",
    },
    payload: new URLSearchParams({
      csrf: csrfFromHtml(consentPage.body),
    }).toString(),
  });
  updateCookies(cookies, consent.headers["set-cookie"]);
  assert.equal(consent.statusCode, 303, consent.body);

  const callback = await app.inject({
    method: "GET",
    url: String(consent.headers.location),
    headers: { cookie: cookieHeader(cookies) },
  });
  assert.equal(callback.statusCode, 303, callback.body);
  const redirect = new URL(String(callback.headers.location));
  assert.equal(
    redirect.origin + redirect.pathname,
    redirectUri,
  );
  assert.equal(redirect.searchParams.get("state"), "integration-state");
  assert.equal(
    redirect.searchParams.get("iss"),
    issuer,
  );
  const code = redirect.searchParams.get("code");
  assert.ok(code);

  const token = await app.inject({
    method: "POST",
    url: "/identity/token",
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      host: "id.example.test",
      "x-forwarded-proto": "https",
    },
    payload: new URLSearchParams({
      grant_type: "authorization_code",
      code,
      redirect_uri: redirectUri,
      client_id: clientId,
      code_verifier: verifier,
      resource,
    }).toString(),
  });
  assert.equal(token.statusCode, 200, token.body);
  const tokenBody = token.json();
  assert.equal(tokenBody.token_type, "Bearer");
  assert.equal(tokenBody.expires_in, 60);
  assert.equal(typeof tokenBody.access_token, "string");
  assert.equal(typeof tokenBody.refresh_token, "string");
  const header = compactSegment(tokenBody.access_token, 0);
  const payload = compactSegment(tokenBody.access_token, 1);
  assert.equal(header.typ, "at+jwt");
  assert.equal(header.alg, "RS256");
  assert.equal(payload.iss, issuer);
  assert.equal(payload.aud, "app-mcp");
  assert.equal(payload.sub, "user-editor");
  assert.equal(payload.client_id, clientId);
  assert.equal(payload.token_use, "access");
  assert.match(String(payload.scope), /(?:^| )app:read(?: |$)/u);
  assert.equal(typeof payload.jti, "string");

  const refresh = (refreshToken: string) =>
    app.inject({
      method: "POST",
      url: "/identity/token",
      headers: {
        "content-type": "application/x-www-form-urlencoded",
        host: "id.example.test",
        "x-forwarded-proto": "https",
      },
      payload: new URLSearchParams({
        grant_type: "refresh_token",
        refresh_token: refreshToken,
        client_id: clientId,
        resource,
      }).toString(),
    });

  const initialRefreshToken = String(tokenBody.refresh_token);
  const rotated = await refresh(initialRefreshToken);
  assert.equal(rotated.statusCode, 200, rotated.body);
  const rotatedRefreshToken = String(rotated.json().refresh_token);
  assert.notEqual(rotatedRefreshToken, initialRefreshToken);

  // Simulate a lost rotation response: the client retries the predecessor.
  const recovered = await refresh(initialRefreshToken);
  assert.equal(recovered.statusCode, 200, recovered.body);
  const recoveredRefreshToken = String(recovered.json().refresh_token);
  assert.notEqual(recoveredRefreshToken, initialRefreshToken);

  // Near-concurrent refreshes of one token are serialized: the second is the
  // single permitted retry instead of racing into grant revocation.
  const concurrent = await Promise.all([
    refresh(recoveredRefreshToken),
    refresh(recoveredRefreshToken),
  ]);
  assert.deepEqual(
    concurrent.map((response) => response.statusCode),
    [200, 200],
  );
  const afterConcurrentRetry = await refresh(
    String(concurrent[1]?.json().refresh_token),
  );
  assert.equal(afterConcurrentRetry.statusCode, 200, afterConcurrentRetry.body);

  // The retry allowance is one-use. Any further replay is treated as theft of
  // the refresh token and ends the whole grant, including its newest token.
  const replay = await refresh(recoveredRefreshToken);
  assert.equal(replay.statusCode, 400, replay.body);
  assert.equal(replay.json().error, "invalid_grant");
  const revoked = await refresh(
    String(afterConcurrentRetry.json().refresh_token),
  );
  assert.equal(revoked.statusCode, 400, revoked.body);
  assert.equal(revoked.json().error, "invalid_grant");
});
