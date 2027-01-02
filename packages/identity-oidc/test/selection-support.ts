import assert from "node:assert/strict";
import { createHash, createPublicKey, verify, type JsonWebKey } from "node:crypto";
import type { TestContext } from "node:test";
import Fastify, { type FastifyInstance } from "fastify";
import {
  createIdentityOidcRuntime,
  generateDevelopmentJwks,
  type AuthorizationDetail,
  type IdentityOidcOptions,
  type IdentityResourceServer,
} from "../src/index.js";
import { InMemoryOidcArtifactStore } from "./in-memory-store.js";

export const ISSUER = "https://id.example.test/identity";
export const API = "https://notes.example.test/mcp";
export const OTHER = "https://plain.example.test/mcp";
export const OPTIONS = "https://notes.example.test/authorization-options/v1";
export const TYPE = "https://notes.example.test/authorization/folder";
export const CLIENT = "assistant";
export const VERIFIER = "v".repeat(64);
export const FORM = { "content-type": "application/x-www-form-urlencoded" };
export const DAY_MS = 86_400_000;

export const notes: IdentityResourceServer = {
  name: "notes",
  resource: API,
  audience: API,
  scopes: ["notes:read", "notes:write", "notes:manage"],
  dynamicClientScopes: ["notes:read", "notes:write"],
  authorizationDetails: { type: TYPE, optionsUrl: OPTIONS },
};
export const plain: IdentityResourceServer = {
  resource: OTHER,
  audience: OTHER,
  scopes: ["plain:read"],
  dynamicClientScopes: ["plain:read"],
};
export const ALL = ["read", "write", "manage"];
export const folders = [
  { identifier: "folder-1", name: "Home <b>", actions: ALL },
  { identifier: "folder-2", name: "Work", actions: ALL },
  { identifier: "folder-3", name: "Shared", actions: ["read"] },
];

export const detail = (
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

export const part = (jwt: string, index: number): Record<string, unknown> =>
  JSON.parse(Buffer.from(jwt.split(".")[index] ?? "", "base64url").toString("utf8")) as Record<string, unknown>;
export const claims = (jwt: string) => part(jwt, 1);

export const start = async (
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

export const WEB_REDIRECT = "https://assistant.example.test/callback";

/** A browser that keeps cookies between requests. */
export const browser = (app: FastifyInstance) => {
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
export type Browser = ReturnType<typeof browser>;

export const authorizationUrl = (values: Record<string, string | undefined> = {}): string => {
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

export const csrf = (html: string): string =>
  /name="csrf" value="([^"]+)"/u.exec(html)?.[1] ?? assert.fail(html);

/** Opens an authorization request and signs in if the browser has to. */
export const openConsent = async (page: Browser, url: string) => {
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

export const key = (identifier: string, resource = API) => JSON.stringify([resource, identifier]);

export const selectionForm = (html: string, selected: Readonly<Record<string, string>>) => {
  const form = new URLSearchParams({ csrf: csrf(html) });
  for (const [identifier, level] of Object.entries(selected)) {
    form.append("entry", key(identifier));
    form.append(`level ${key(identifier)}`, level);
  }
  return form;
};

export const redeem = async (app: FastifyInstance, values: Record<string, string>) =>
  app.inject({
    method: "POST",
    url: "/identity/token",
    headers: FORM,
    payload: new URLSearchParams({ client_id: CLIENT, ...values }).toString(),
  });

export const codeOf = (location: unknown): string =>
  new URL(String(location)).searchParams.get("code") ?? assert.fail(String(location));

export const exchange = (app: FastifyInstance, code: string, extra: Record<string, string> = {}) =>
  redeem(app, {
    grant_type: "authorization_code",
    code,
    redirect_uri: WEB_REDIRECT,
    code_verifier: VERIFIER,
    resource: API,
    ...extra,
  });

export const refresh = (app: FastifyInstance, token: string, extra: Record<string, string> = {}) =>
  redeem(app, { grant_type: "refresh_token", refresh_token: token, ...extra });

export const connectCode = async (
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

export const connect = async (
  app: FastifyInstance,
  page: Browser,
  selected: Readonly<Record<string, string>>,
  values: Record<string, string | undefined> = {},
  resource = API,
) => {
  const response = await exchange(app, await connectCode(page, selected, values), { resource });
  assert.equal(response.statusCode, 200, response.body);
  return response.json() as {
    access_token: string;
    refresh_token: string;
    authorization_details: AuthorizationDetail[];
  };
};
