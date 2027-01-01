import assert from "node:assert/strict";
import { createHash, createPublicKey, verify, type JsonWebKey } from "node:crypto";
import { test, type TestContext } from "node:test";
import Fastify, { type FastifyInstance } from "fastify";
import {
  createIdentityOidcRuntime,
  generateDevelopmentJwks,
  type AuthorizationDetail,
  type IdentityOidcOptions,
  type IdentityResourceServer,
} from "../src/index.js";
import { InMemoryOidcArtifactStore } from "./in-memory-store.js";

const ISSUER = "https://id.example.test/identity";
const API = "https://notes.example.test/mcp";
const OTHER = "https://plain.example.test/mcp";
const OPTIONS = "https://notes.example.test/authorization-options/v1";
const TYPE = "https://notes.example.test/authorization/folder";
const CLIENT = "assistant";
const VERIFIER = "v".repeat(64);
const FORM = { "content-type": "application/x-www-form-urlencoded" };
const DAY_MS = 86_400_000;

const notes: IdentityResourceServer = {
  name: "notes",
  resource: API,
  audience: API,
  scopes: ["notes:read", "notes:write", "notes:manage"],
  dynamicClientScopes: ["notes:read", "notes:write"],
  authorizationDetails: { type: TYPE, optionsUrl: OPTIONS },
};
const plain: IdentityResourceServer = {
  resource: OTHER,
  audience: OTHER,
  scopes: ["plain:read"],
  dynamicClientScopes: ["plain:read"],
};
const ALL = ["read", "write", "manage"];
const folders = [
  { identifier: "folder-1", name: "Home <b>", actions: ALL },
  { identifier: "folder-2", name: "Work", actions: ALL },
  { identifier: "folder-3", name: "Shared", actions: ["read"] },
];

const detail = (
  identifier: string,
  actions: readonly string[] = ["read"],
  extra: Record<string, unknown> = {},
): AuthorizationDetail => ({
  type: TYPE,
  locations: [API],
  identifier,
  actions,
  ...extra,
});

const part = (jwt: string, index: number): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split(".")[index] ?? "", "base64url").toString("utf8")) as Record<string, unknown>;
const claims = (jwt: string) => part(jwt, 1);

const start = async (
  t: TestContext,
  input: {
    readonly options?: (authorization: string) => Response | Promise<Response>;
    readonly extra?: Partial<IdentityOidcOptions>;
  } = {},
) => {
  const jwks = generateDevelopmentJwks();
  const artifacts = new InMemoryOidcArtifactStore();
  const grants: string[] = [];
  const upsert = artifacts.upsert.bind(artifacts);
  artifacts.upsert = async (value) => {
    if (value.model === "Grant") grants.push(value.id);
    await upsert(value);
  };
  const requests: { url: string; token: string; init: RequestInit | undefined }[] = [];
  const state = { options: input.options ?? (() => Response.json(folders)) };
  const app = Fastify({ logger: false });
  const runtime = createIdentityOidcRuntime(
    {
      async authenticatePassword(login, password) {
        return password === "correct-password"
          ? { id: "user-1", login, displayName: "Person", status: "active", authenticationVersion: 3 }
          : null;
      },
      async findAccountById(id) {
        return { id, login: id, displayName: id, status: "active", authenticationVersion: 3 };
      },
    },
    artifacts,
    {
      issuer: ISSUER,
      jwks,
      cookieKeys: ["a".repeat(48), "b".repeat(48)],
      interactionCsrfKey: "c".repeat(48),
      secureCookies: false,
      resources: [notes, plain],
      staticClients: [
        {
          client_id: CLIENT,
          client_name: "Assistant",
          application_type: "web",
          redirect_uris: ["https://assistant.example.test/callback"],
          grant_types: ["authorization_code", "refresh_token"],
          response_types: ["code"],
          token_endpoint_auth_method: "none",
        },
      ],
      authorizationOptionsFetch: async (url, init) => {
        const authorization = new Headers(init?.headers).get("authorization") ?? "";
        requests.push({ url: String(url), token: authorization.slice(7), init });
        return state.options(authorization);
      },
      ...input.extra,
    },
  );
  await runtime.registerHttp(app);
  t.after(() => app.close());
  return { app, grants, jwks, requests, state };
};

const WEB_REDIRECT = "https://assistant.example.test/callback";

/** A browser that keeps cookies between requests. */
const browser = (app: FastifyInstance) => {
  const cookies = new Map<string, string>();
  const request = async (url: string, form?: URLSearchParams) => {
    const response = await app.inject({
      method: form === undefined ? "GET" : "POST",
      url: url.replace("https://id.example.test", ""),
      headers: {
        cookie: [...cookies].map(([name, value]) => `${name}=${value}`).join("; "),
        ...(form === undefined ? {} : FORM),
      },
      ...(form === undefined ? {} : { payload: form.toString() }),
    });
    for (const header of [response.headers["set-cookie"] ?? []].flat()) {
      const pair = header.split(";", 1)[0] ?? "";
      const at = pair.indexOf("=");
      cookies.set(pair.slice(0, at), pair.slice(at + 1));
    }
    return response;
  };
  return { request };
};
type Browser = ReturnType<typeof browser>;

const authorizationUrl = (values: Record<string, string | undefined> = {}): string => {
  const parameters = new URLSearchParams({
    response_type: "code",
    client_id: CLIENT,
    redirect_uri: WEB_REDIRECT,
    scope: "notes:read notes:write",
    resource: API,
    state: "s",
    code_challenge: createHash("sha256").update(VERIFIER).digest("base64url"),
    code_challenge_method: "S256",
  });
  for (const [name, value] of Object.entries(values))
    if (value === undefined) parameters.delete(name);
    else parameters.set(name, value);
  return `/identity/auth?${parameters.toString()}`;
};

const csrf = (html: string): string =>
  /name="csrf" value="([^"]+)"/u.exec(html)?.[1] ?? assert.fail(html);

/** Opens an authorization request and signs in if the browser has to. */
const openConsent = async (page: Browser, url: string) => {
  let response = await page.request(url);
  for (let step = 0; step < 6; step += 1) {
    const location = response.headers.location;
    if (location === undefined || String(location).startsWith(WEB_REDIRECT))
      return { response, url: undefined };
    const current = String(location);
    response = await page.request(current);
    if (response.body.includes('name="password"'))
      response = await page.request(
        `${current}/login`,
        new URLSearchParams({ csrf: csrf(response.body), login: "person", password: "correct-password" }),
      );
    else if (response.headers.location === undefined) return { response, url: current };
  }
  return assert.fail("no consent page");
};

const key = (identifier: string, resource = API) => JSON.stringify([resource, identifier]);

const selectionForm = (html: string, selected: Readonly<Record<string, string>>) => {
  const form = new URLSearchParams({ csrf: csrf(html) });
  for (const [identifier, level] of Object.entries(selected)) {
    form.append("entry", key(identifier));
    form.append(`level ${key(identifier)}`, level);
  }
  return form;
};

const redeem = async (app: FastifyInstance, values: Record<string, string>) =>
  app.inject({
    method: "POST",
    url: "/identity/token",
    headers: FORM,
    payload: new URLSearchParams({ client_id: CLIENT, ...values }).toString(),
  });

const codeOf = (location: unknown): string =>
  new URL(String(location)).searchParams.get("code") ?? assert.fail(String(location));

const exchange = (app: FastifyInstance, code: string, extra: Record<string, string> = {}) =>
  redeem(app, {
    grant_type: "authorization_code",
    code,
    redirect_uri: WEB_REDIRECT,
    code_verifier: VERIFIER,
    resource: API,
    ...extra,
  });

const refresh = (app: FastifyInstance, token: string, extra: Record<string, string> = {}) =>
  redeem(app, { grant_type: "refresh_token", refresh_token: token, ...extra });

const connectCode = async (
  page: Browser,
  selected: Readonly<Record<string, string>>,
  values: Record<string, string | undefined> = {},
) => {
  const consent = await openConsent(page, authorizationUrl(values));
  assert.equal(consent.response.statusCode, 200, consent.response.body);
  assert.ok(consent.url, String(consent.response.headers.location));
  const confirmed = await page.request(
    `${consent.url}/confirm`,
    selectionForm(consent.response.body, selected),
  );
  assert.equal(confirmed.statusCode, 303, confirmed.body);
  const callback = await page.request(String(confirmed.headers.location));
  return codeOf(callback.headers.location);
};

const connect = async (
  app: FastifyInstance,
  page: Browser,
  selected: Readonly<Record<string, string>>,
  values: Record<string, string | undefined> = {},
) => {
  const response = await exchange(app, await connectCode(page, selected, values));
  assert.equal(response.statusCode, 200, response.body);
  return response.json() as {
    access_token: string;
    refresh_token: string;
    authorization_details: AuthorizationDetail[];
  };
};

test("two connections of one application in one browser keep their own selection", async (t) => {
  const { app } = await start(t);
  const page = browser(app);
  const first = await connect(app, page, { "folder-1": "write" });
  const second = await connect(app, page, { "folder-2": "read" });

  const firstDetails = [detail("folder-1", ["read", "write"])];
  const secondDetails = [detail("folder-2")];
  for (const [connection, expected] of [[first, firstDetails], [second, secondDetails]] as const) {
    assert.deepEqual(connection.authorization_details, expected);
    assert.deepEqual(claims(connection.access_token)["authorization_details"], expected);
    assert.doesNotMatch(JSON.stringify(claims(connection.access_token)), /Home|Work/u);
  }
  assert.equal(claims(first.access_token)["sub"], claims(second.access_token)["sub"]);
  assert.equal(claims(first.access_token)["client_id"], claims(second.access_token)["client_id"]);
  assert.notEqual(claims(first.access_token)["grant_id"], claims(second.access_token)["grant_id"]);

  // Refreshing either one changes neither, in any order, with no offline_access.
  let firstToken = first.refresh_token;
  let secondToken = second.refresh_token;
  for (let round = 0; round < 3; round += 1) {
    const a = await refresh(app, firstToken);
    assert.equal(a.statusCode, 200, a.body);
    assert.deepEqual(a.json().authorization_details, firstDetails);
    assert.deepEqual(claims(a.json().access_token)["authorization_details"], firstDetails);
    firstToken = a.json().refresh_token;
    const b = await refresh(app, secondToken);
    assert.deepEqual(claims(b.json().access_token)["authorization_details"], secondDetails);
    secondToken = b.json().refresh_token;
  }

  // Ending one leaves the other alone.
  const revoked = await app.inject({
    method: "POST",
    url: "/identity/token/revocation",
    headers: FORM,
    payload: new URLSearchParams({ client_id: CLIENT, token: firstToken }).toString(),
  });
  assert.equal(revoked.statusCode, 200, revoked.body);
  assert.equal((await refresh(app, firstToken)).json().error, "invalid_grant");
  assert.equal((await refresh(app, secondToken)).statusCode, 200);
});

test("a selection survives until the connection ends", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: new Date("2027-01-01T00:00:00Z") });
  const { app } = await start(t);
  let token = (await connect(app, browser(app), { "folder-1": "write" })).refresh_token;
  for (let day = 0; day < 60; day += 20) {
    t.mock.timers.tick(20 * DAY_MS);
    const response = await refresh(app, token);
    assert.equal(response.statusCode, 200, `day ${day + 20}: ${response.body}`);
    assert.deepEqual(response.json().authorization_details, [detail("folder-1", ["read", "write"])]);
    token = response.json().refresh_token;
  }
});

test("the resource is asked with a short-lived token for its options URL only", async (t) => {
  const { app, jwks, requests } = await start(t);
  await connect(app, browser(app), { "folder-1": "read" });
  // Once to show the page and once to check what was submitted.
  assert.equal(requests.length, 2);
  for (const { url, token, init } of requests) {
    assert.equal(url, OPTIONS);
    assert.equal(init?.redirect, "error");
    assert.ok(init?.signal);
    const [header, payload, signature] = token.split(".");
    const publicKey = createPublicKey({ key: jwks.keys[0] as unknown as JsonWebKey, format: "jwk" });
    assert.equal(
      verify("sha256", Buffer.from(`${header}.${payload}`), publicKey, Buffer.from(signature ?? "", "base64url")),
      true,
    );
    assert.deepEqual([part(token, 0)["alg"], part(token, 0)["typ"]], ["RS256", "at+jwt"]);
    const { iss, sub, aud, scope, exp, iat, jti, client_id, auth_ver } = claims(token);
    assert.deepEqual(
      { iss, sub, aud, scope, client_id, auth_ver },
      {
        iss: ISSUER,
        sub: "user-1",
        aud: OPTIONS,
        scope: "authorization-options:read",
        client_id: ISSUER,
        auth_ver: 3,
      },
    );
    assert.equal(Number(exp) - Number(iat), 60);
    assert.equal(typeof jti, "string");
  }
});

test("the consent page offers only what the scopes allow, unselected and escaped", async (t) => {
  const { app } = await start(t);
  const { response } = await openConsent(browser(app), authorizationUrl());
  assert.match(response.body, /Home &lt;b&gt;/u);
  assert.doesNotMatch(response.body, /Home <b>/u);
  assert.match(response.body, />Read and write</u);
  assert.doesNotMatch(response.body, /[Mm]anage/u);
  assert.doesNotMatch(response.body, / checked/u);
  assert.doesNotMatch(response.body, /<script/u);
  // Scopes and details are shown together (RFC 9396 section 3.1).
  assert.match(response.body, /<li>Write notes<\/li>/u);
});

test("nothing is granted without a valid selection", async (t) => {
  const { app, grants, state } = await start(t);
  const page = browser(app);
  const consent = await openConsent(page, authorizationUrl());
  const submit = (form: URLSearchParams) => page.request(`${consent.url}/confirm`, form);
  const html = consent.response.body;

  const empty = await submit(selectionForm(html, {}));
  assert.equal(empty.statusCode, 400);
  assert.match(empty.body, /Select at least one entry/u);

  const foreign = selectionForm(html, { "folder-1": "read" });
  foreign.append("entry", key("folder-99"));
  const wrongResource = new URLSearchParams({ csrf: csrf(html) });
  wrongResource.append("entry", key("folder-1", OTHER));
  wrongResource.append(`level ${key("folder-1", OTHER)}`, "read");
  const noLevel = new URLSearchParams({ csrf: csrf(html), entry: key("folder-1") });
  for (const form of [
    foreign,
    wrongResource,
    noLevel,
    selectionForm(html, { "folder-1": "manage" }),
    selectionForm(html, { "folder-3": "write" }),
    selectionForm(html, { "folder-1": "admin" }),
  ]) {
    const refused = await submit(form);
    assert.equal(refused.statusCode, 400, form.toString());
    assert.match(refused.body, /has changed/u);
  }

  // An entry the person lost between the two steps.
  state.options = () => Response.json(folders.slice(1));
  assert.equal((await submit(selectionForm(html, { "folder-1": "read" }))).statusCode, 400);
  assert.deepEqual(grants, []);

  // The same page still works once the selection is valid.
  const confirmed = await submit(selectionForm(html, { "folder-2": "read" }));
  assert.equal(confirmed.statusCode, 303, confirmed.body);
  assert.equal(grants.length, 1);
});

test("a resource that cannot answer leads to no access", async (t) => {
  const { app, state } = await start(t);
  const page = browser(app);
  const many = Array.from({ length: 501 }, (_, index) => ({ identifier: `f${index}`, name: "x", actions: ["read"] }));
  const cases: readonly [string, () => Response | Promise<Response>, number][] = [
    ["network", () => Promise.reject(new TypeError("fetch failed")), 503],
    ["status", () => new Response(null, { status: 500 }), 503],
    ["unauthorized", () => new Response(null, { status: 401 }), 503],
    ["not JSON", () => new Response("<html>"), 503],
    ["not a list", () => Response.json({ options: [] }), 503],
    ["no actions", () => Response.json([{ identifier: "a", name: "A", actions: [] }]), 503],
    ["duplicate", () => Response.json([folders[0], folders[0]]), 503],
    ["too many", () => Response.json(many), 503],
    ["too large", () => new Response(JSON.stringify([{ ...folders[0], filler: "x".repeat(300_000) }])), 503],
    ["unknown account", () => new Response(null, { status: 403 }), 403],
    ["nothing to share", () => Response.json([]), 403],
    ["nothing within the scopes", () => Response.json([{ identifier: "a", name: "A", actions: ["manage"] }]), 403],
  ];
  for (const [name, options, status] of cases) {
    state.options = options;
    const { response } = await openConsent(page, authorizationUrl());
    assert.equal(response.statusCode, status, `${name}: ${response.body}`);
    assert.match(response.body, /No access was granted/u, name);
    assert.doesNotMatch(response.body, /\/confirm"/u, name);
  }

  // Failing between the two steps grants nothing either.
  state.options = () => Response.json(folders);
  const consent = await openConsent(page, authorizationUrl());
  state.options = () => new Response(null, { status: 500 });
  const confirmed = await page.request(
    `${consent.url}/confirm`,
    selectionForm(consent.response.body, { "folder-1": "read" }),
  );
  assert.equal(confirmed.statusCode, 503, confirmed.body);
});

test("details an application asks for limit and preselect, but never decide", async (t) => {
  const { app } = await start(t);
  const page = browser(app);
  const requested = { authorization_details: JSON.stringify([detail("folder-2"), detail("folder-404")]) };
  const { response } = await openConsent(page, authorizationUrl(requested));
  assert.match(response.body, /checked> <span>Work</u);
  assert.doesNotMatch(response.body, /Home|folder-404|Read and write/u);

  const granted = await connect(app, page, { "folder-2": "read" }, requested);
  assert.deepEqual(granted.authorization_details, [detail("folder-2")]);

  // Pushed requests are held to the same rules.
  const push = (details: unknown) =>
    app.inject({
      method: "POST",
      url: "/identity/request",
      headers: FORM,
      payload: new URLSearchParams({
        ...Object.fromEntries(new URL(authorizationUrl(), ISSUER).searchParams),
        authorization_details: JSON.stringify(details),
      }).toString(),
    });
  assert.equal((await push([detail("folder-2")])).statusCode, 201);
  assert.equal((await push([detail("folder-2", [])])).json().error, "invalid_authorization_details");

  const unavailable = await openConsent(
    page,
    authorizationUrl({ authorization_details: JSON.stringify([detail("folder-404")]) }),
  );
  assert.equal(unavailable.response.statusCode, 403);
});

test("unknown and malformed details are refused", async (t) => {
  const { app } = await start(t);
  const cases: readonly [unknown, string][] = [
    [[{ ...detail("folder-1"), type: "https://other.example.test/type" }], "invalid_authorization_details"],
    [[detail("folder-1", ["read"], { extra: true })], "invalid_authorization_details"],
    [[detail("folder-1", ["read"], { datatypes: ["x"] })], "invalid_authorization_details"],
    [[{ type: TYPE, locations: [API], actions: ["read"] }], "invalid_authorization_details"],
    [[{ type: TYPE, locations: [API], identifier: "folder-1" }], "invalid_authorization_details"],
    [[{ type: TYPE, identifier: "folder-1", actions: ["read"] }], "invalid_authorization_details"],
    [[detail("")], "invalid_authorization_details"],
    [[detail("folder-1", [])], "invalid_authorization_details"],
    [[detail("folder-1", ["read", "read"])], "invalid_authorization_details"],
    [[detail("folder-1", ["read"], { actions: "read" })], "invalid_authorization_details"],
    [[detail("folder-1", ["read"], { locations: [OTHER] })], "invalid_authorization_details"],
    [[detail("folder-1", ["read"], { locations: [API, OTHER] })], "invalid_authorization_details"],
    [[detail("folder-1", ["read"], { locations: [API.toUpperCase()] })], "invalid_authorization_details"],
    [[detail("folder-1"), detail("folder-1", ["read", "write"])], "invalid_authorization_details"],
    [{ type: TYPE }, "invalid_request"],
    ["x", "invalid_request"],
  ];
  for (const [details, error] of cases) {
    const response = await app.inject({
      url: authorizationUrl({ authorization_details: JSON.stringify(details) }),
    });
    const location = new URL(String(response.headers.location), ISSUER);
    assert.equal(location.searchParams.get("error"), error, JSON.stringify(details));
    assert.equal(location.searchParams.get("iss"), ISSUER);
  }
  // Without the resource it belongs to, a detail cannot be granted.
  for (const resource of [undefined, OTHER]) {
    const response = await app.inject({
      url: authorizationUrl({ resource, scope: "plain:read", authorization_details: JSON.stringify([detail("folder-1")]) }),
    });
    const error = new URL(String(response.headers.location), ISSUER).searchParams.get("error");
    assert.ok(error === "invalid_target" || error === "invalid_authorization_details", String(error));
  }
});

test("token requests can narrow the selection but never widen it", async (t) => {
  const { app } = await start(t);
  const page = browser(app);
  const selected = { "folder-1": "write", "folder-2": "read" };
  const narrow = { authorization_details: JSON.stringify([detail("folder-1")]) };

  const code = await exchange(app, await connectCode(page, selected), narrow);
  assert.equal(code.statusCode, 200, code.body);
  assert.deepEqual(claims(code.json().access_token)["authorization_details"], [detail("folder-1")]);

  // Narrowing holds for that token only; the connection keeps its selection.
  let token = code.json().refresh_token as string;
  const full = await refresh(app, token);
  assert.equal(full.json().authorization_details.length, 2);
  token = full.json().refresh_token;

  for (const details of [
    [detail("folder-2", ["read", "write"])],
    [detail("folder-3")],
    [detail("folder-1"), detail("folder-3")],
    [detail("folder-1", ["read"], { extra: 1 })],
  ]) {
    const refused = await refresh(app, token, { authorization_details: JSON.stringify(details) });
    assert.equal(refused.statusCode, 400);
    assert.equal(refused.json().error, "invalid_authorization_details", refused.body);
  }
  const malformed = await refresh(app, token, { authorization_details: "{" });
  assert.equal(malformed.json().error, "invalid_request");

  // A refused request does not use up the refresh token.
  const after = await refresh(app, token, narrow);
  assert.equal(after.statusCode, 200, after.body);
  assert.deepEqual(after.json().authorization_details, [detail("folder-1")]);

  const widened = await exchange(app, await connectCode(page, { "folder-2": "read" }), narrow);
  assert.equal(widened.json().error, "invalid_authorization_details", widened.body);
});

test("prompt=none cannot reuse the selection of another connection", async (t) => {
  const { app } = await start(t);
  const page = browser(app);
  await connect(app, page, { "folder-1": "read" });
  const { response } = await openConsent(page, authorizationUrl({ prompt: "none" }));
  const location = new URL(String(response.headers.location));
  assert.equal(location.searchParams.get("error"), "consent_required");
  assert.equal(location.searchParams.get("code"), null);
});

test("connections made before a resource required a selection get no more tokens", async (t) => {
  let current: IdentityResourceServer = { ...notes, resource: "https://live.example.test/mcp" };
  delete (current as { authorizationDetails?: unknown }).authorizationDetails;
  const live = current.resource;
  const { app } = await start(t, {
    extra: {
      resources: [plain],
      findManagedResource: async (indicator) => (indicator === live ? current : undefined),
      listManagedResources: async () => [current],
    },
  });
  const types = async () =>
    (await app.inject({ url: "/identity/.well-known/openid-configuration" })).json()
      .authorization_details_types_supported as string[];
  assert.deepEqual(await types(), []);
  const page = browser(app);
  const code = await connectCode(page, {}, { resource: live });
  const before = await exchange(app, code, { resource: live });
  assert.equal(before.statusCode, 200, before.body);
  assert.equal(before.json().authorization_details, undefined);
  assert.equal(claims(before.json().access_token)["grant_id"], undefined);

  // Administrators can switch it on while the server runs.
  current = { ...current, authorizationDetails: { type: TYPE, optionsUrl: OPTIONS } };
  assert.deepEqual(await types(), [TYPE]);
  const refused = await refresh(app, before.json().refresh_token);
  assert.equal(refused.json().error, "invalid_grant", refused.body);
  const { response } = await openConsent(
    page,
    authorizationUrl({
      resource: live,
      authorization_details: JSON.stringify([{ ...detail("folder-1"), locations: [live] }]),
    }),
  );
  assert.match(response.body, /checked> <span>Home/u);

});

test("turning the selection off ends limited connections instead of widening them", async (t) => {
  let current = notes;
  let moved = false;
  const { app } = await start(t, {
    extra: {
      resources: [plain],
      findManagedResource: async (indicator) =>
        indicator === API || (moved && indicator === current.resource) ? current : undefined,
      listManagedResources: async () => [current],
    },
  });
  const page = browser(app);
  const limited = await exchange(app, await connectCode(page, { "folder-1": "read" }));
  assert.equal(limited.statusCode, 200, limited.body);
  const pending = await connectCode(page, { "folder-2": "read" });

  const { authorizationDetails: _off, ...open } = notes;
  current = open;
  for (const change of [
    () => undefined,
    // Earlier URLs stay bound to the resource.
    () => { current = { ...open, resource: "https://new.example.test/mcp" }; moved = true; },
  ]) {
    change();
    for (const resource of [API, current.resource]) {
      const refused = await refresh(app, limited.json().refresh_token, { resource });
      assert.equal(refused.json().error, "invalid_grant", refused.body);
      assert.equal(refused.json().access_token, undefined);
    }
  }
  assert.equal((await exchange(app, pending)).json().error, "invalid_grant");

  // The same browser is asked again and gets a connection of its own.
  current = open;
  const { response } = await openConsent(page, authorizationUrl());
  assert.match(response.body, /name="csrf"/u);
  current = notes;
  const back = await refresh(app, limited.json().refresh_token);
  assert.equal(back.statusCode, 200, back.body);
});

test("a token carries only the details of its own resource", async (t) => {
  const second: IdentityResourceServer = {
    ...notes,
    name: "second",
    resource: "https://second.example.test/mcp",
    audience: "https://second.example.test/mcp",
  };
  const { app } = await start(t, { extra: { resources: [notes, second, plain] } });
  const page = browser(app);
  const url = `${authorizationUrl({ scope: "notes:read plain:read" })}&${new URLSearchParams([
    ["resource", second.resource],
    ["resource", OTHER],
  ]).toString()}`;
  const consent = await openConsent(page, url);
  const form = selectionForm(consent.response.body, { "folder-1": "read" });
  form.append("entry", key("folder-2", second.resource));
  form.append(`level ${key("folder-2", second.resource)}`, "read");
  const confirmed = await page.request(`${consent.url}/confirm`, form);
  const callback = await page.request(String(confirmed.headers.location));
  const first = await exchange(app, codeOf(callback.headers.location));
  assert.equal(first.statusCode, 200, first.body);
  assert.deepEqual(claims(first.json().access_token)["authorization_details"], [detail("folder-1")]);
  const next = await refresh(app, first.json().refresh_token, { resource: second.resource });
  assert.deepEqual(claims(next.json().access_token)["authorization_details"], [
    { ...detail("folder-2"), locations: [second.resource] },
  ]);
  const other = await refresh(app, next.json().refresh_token, { resource: OTHER });
  assert.equal(other.statusCode, 200, other.body);
  assert.equal(claims(other.json().access_token)["authorization_details"], undefined);
});

test("machine credentials cannot carry authorization details", async (t) => {
  const { app } = await start(t);
  const response = await redeem(app, {
    grant_type: "client_credentials",
    resource: API,
    authorization_details: JSON.stringify([detail("folder-1")]),
  });
  assert.equal(response.statusCode, 400);
  assert.equal(response.json().access_token, undefined);
});

test("an options URL must be HTTPS and free of credentials", () => {
  for (const optionsUrl of [
    "http://notes.example.test/options",
    "http://127.0.0.1/options",
    "https://user:secret@notes.example.test/options",
    "https://notes.example.test/options#part",
    "options",
  ])
    assert.throws(
      () =>
        createIdentityOidcRuntime(
          { authenticatePassword: async () => null, findAccountById: async () => null },
          new InMemoryOidcArtifactStore(),
          {
            issuer: ISSUER,
            jwks: generateDevelopmentJwks(),
            cookieKeys: ["a".repeat(48), "b".repeat(48)],
            interactionCsrfKey: "c".repeat(48),
            resources: [{ ...notes, authorizationDetails: { type: TYPE, optionsUrl } }],
          },
        ),
      TypeError,
      optionsUrl,
    );
});
