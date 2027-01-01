import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { identityId } from "@nightmoss-identity/identity-core";
import type { FastifyInstance } from "fastify";
import { buildServer, type IdentityServer } from "../src/app.js";
import { loadConfig, type IdentityServerConfig } from "../src/config.js";

export const ADMIN = {
  login: "admin@example.test",
  displayName: "Ada Admin",
  password: "Aa1!correct-horse-staple",
};
export const BOOTSTRAP_TOKEN = "bootstrap-token-for-tests-only-0123456789";
export const WEB_SECRET = "web-client-secret-for-tests-only-0123456789";
export const sha256 = (value: string): string =>
  createHash("sha256").update(value).digest("base64url");

/** Registered by `bootstrap`, as an administrator would. */
export const REGISTRY = {
  resources: [
    {
      name: "orders",
      resource: "https://orders.example.test/api",
      audience: "orders-api",
      scopes: ["orders:read", "orders:write", "orders:admin"],
      serviceAccountScopes: ["orders:read", "orders:write"],
      dynamicClientScopes: ["orders:read"],
    },
  ],
  clients: [
    {
      clientId: "wiki",
      name: "Wiki",
      redirectUris: ["https://wiki.example.test/callback"],
      secretHash: `sha256:${sha256(WEB_SECRET)}`,
    },
    {
      clientId: "orders-spa",
      redirectUris: ["https://orders.example.test/callback"],
    },
  ],
};

export interface Harness {
  readonly server: IdentityServer;
  readonly app: FastifyInstance;
  readonly config: IdentityServerConfig;
  readonly base: string;
  readonly directory: string;
  readonly environment: Record<string, string>;
}

type Hooks = { after(fn: () => unknown): void };

export const temporaryDirectory = async (t: Hooks): Promise<string> => {
  const directory = await mkdtemp(join(tmpdir(), "nightmoss-identity-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  return directory;
};

export const environmentFor = (
  directory: string,
  issuer: string,
  extra: Record<string, string> = {},
): Record<string, string> => ({
  IDENTITY_ISSUER: issuer,
  IDENTITY_DATA_DIR: join(directory, "data"),
  IDENTITY_BOOTSTRAP_TOKEN_SHA256: sha256(BOOTSTRAP_TOKEN),
  ...extra,
});

export const start = async (
  t: Hooks,
  input: {
    readonly issuer?: string;
    readonly environment?: Record<string, string>;
    readonly directory?: string;
    readonly fetch?: typeof globalThis.fetch;
  } = {},
): Promise<Harness> => {
  const issuer = input.issuer ?? "https://id.example.test";
  const directory = input.directory ?? (await temporaryDirectory(t));
  const environment = environmentFor(directory, issuer, input.environment);
  const config = loadConfig(environment);
  const server = await buildServer(config, {
    logger: false,
    ...(input.fetch === undefined ? {} : { fetch: input.fetch }),
  });
  t.after(() => server.close());
  await server.app.ready();
  return {
    server,
    app: server.app,
    config,
    base: new URL(issuer).pathname.replace(/\/$/u, ""),
    directory,
    environment,
  };
};

export const bootstrap = async (harness: Harness): Promise<void> => {
  const response = await harness.app.inject({
    method: "POST",
    url: `${harness.base}/v1/bootstrap`,
    headers: { "x-identity-bootstrap-token": BOOTSTRAP_TOKEN },
    payload: ADMIN,
  });
  assert.equal(response.statusCode, 201, response.body);
  const { registry, database } = harness.server.identity;
  const admin = await database.reads.users.findByNormalizedLogin(ADMIN.login);
  assert.ok(admin);
  const actor = identityId<"user">(admin.id);
  for (const resource of REGISTRY.resources) await registry.saveResource(actor, resource);
  for (const client of REGISTRY.clients) await registry.saveApplication(actor, client);
};

const VERIFIER = "v".repeat(64);
const form = (values: Record<string, string>) => ({
  headers: { "content-type": "application/x-www-form-urlencoded" },
  payload: new URLSearchParams(values).toString(),
});
const csrf = (html: string): string => {
  const value = /name="csrf" value="([^"]+)"/u.exec(html)?.[1];
  assert.ok(value, html);
  return value;
};

export const basic = (clientId: string, secret: string): string =>
  `Basic ${Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(secret)}`).toString("base64")}`;

export const claims = (jwt: string): Record<string, unknown> =>
  JSON.parse(
    Buffer.from(jwt.split(".")[1] ?? "", "base64url").toString("utf8"),
  ) as Record<string, unknown>;

/**
 * Runs the authorization-code flow with PKCE as a browser would: sign in,
 * approve consent when asked, then exchange the code.
 */
export const signIn = async (
  harness: Harness,
  input: {
    readonly clientId: string;
    readonly redirectUri: string;
    readonly scope: string;
    readonly resource?: string;
    readonly clientSecret?: string;
    readonly prompt?: string;
    /** What is checked on the consent page. */
    readonly selection?: Record<string, string>;
    readonly beforeExchange?: () => Promise<void>;
  },
) => {
  const { app, base } = harness;
  const cookies = new Map<string, string>();
  const take = (value: string | readonly string[] | undefined): void => {
    for (const header of value === undefined ? [] : [value].flat()) {
      const pair = header.split(";", 1)[0] ?? "";
      const at = pair.indexOf("=");
      if (at > 0) cookies.set(pair.slice(0, at), pair.slice(at + 1));
    }
  };
  const cookie = (): string =>
    [...cookies].map(([name, value]) => `${name}=${value}`).join("; ");
  let location = `${base}/auth?${new URLSearchParams({
    response_type: "code",
    client_id: input.clientId,
    redirect_uri: input.redirectUri,
    scope: input.scope,
    state: "state",
    code_challenge: sha256(VERIFIER),
    code_challenge_method: "S256",
    ...(input.resource === undefined ? {} : { resource: input.resource }),
    ...(input.prompt === undefined ? {} : { prompt: input.prompt }),
  }).toString()}`;
  let code: string | null = null;
  for (let step = 0; step < 12 && code === null; step += 1) {
    if (location.startsWith(input.redirectUri)) {
      const url = new URL(location);
      code = url.searchParams.get("code");
      assert.ok(code, location);
      break;
    }
    const path = location.startsWith("http")
      ? new URL(location).pathname + new URL(location).search
      : location;
    const response = await app.inject({
      method: "GET",
      url: path,
      headers: { cookie: cookie() },
    });
    take(response.headers["set-cookie"]);
    if (response.statusCode === 303 || response.statusCode === 302) {
      location = String(response.headers.location);
      continue;
    }
    assert.equal(response.statusCode, 200, response.body);
    const isLogin = /name="password"/u.test(response.body);
    let submitted = await app.inject({
      method: "POST",
      url: `${path}/${isLogin ? "login" : "confirm"}`,
      headers: { cookie: cookie(), ...form({}).headers },
      payload: new URLSearchParams({
        csrf: csrf(response.body),
        ...(isLogin ? { login: ADMIN.login, password: ADMIN.password } : input.selection),
      }).toString(),
    });
    take(submitted.headers["set-cookie"]);
    if (isLogin && submitted.statusCode === 200 && submitted.body.includes('value="continue"')) {
      const ticket = /name="ticket" value="([^"]+)"/u.exec(submitted.body)?.[1];
      assert.ok(ticket);
      submitted = await app.inject({
        method: "POST", url: path + "/second-factor/choice",
        headers: { cookie: cookie(), ...form({}).headers },
        payload: new URLSearchParams({ csrf: csrf(submitted.body), ticket, choice: "continue" }).toString(),
      });
      take(submitted.headers["set-cookie"]);
    }
    assert.equal(submitted.statusCode, 303, submitted.body);
    location = String(submitted.headers.location);
  }
  assert.ok(code, `no authorization code, stopped at ${location}`);
  await input.beforeExchange?.();
  const exchange = await app.inject({
    method: "POST",
    url: `${base}/token`,
    ...form({
      grant_type: "authorization_code",
      code,
      redirect_uri: input.redirectUri,
      code_verifier: VERIFIER,
      ...(input.clientSecret === undefined ? { client_id: input.clientId } : {}),
      ...(input.resource === undefined ? {} : { resource: input.resource }),
    }),
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      ...(input.clientSecret === undefined
        ? {}
        : { authorization: basic(input.clientId, input.clientSecret) }),
    },
  });
  assert.equal(exchange.statusCode, 200, exchange.body);
  return exchange.json() as Record<string, string>;
};

/** An access token for the built-in Identity Management API. */
export const administratorToken = async (harness: Harness): Promise<string> => {
  const tokens = await signIn(harness, {
    clientId: "nightmoss-identity-cli",
    redirectUri: "http://127.0.0.1:53682/callback",
    scope: "identity:users:read identity:users:write",
    resource: `${harness.config.issuer}/v1`,
  });
  assert.ok(tokens.access_token);
  return tokens.access_token;
};

export const clientCredentials = (
  harness: Harness,
  client: { readonly clientId: string; readonly clientSecret: string },
  values: Record<string, string>,
): Promise<Awaited<ReturnType<FastifyInstance["inject"]>>> =>
  harness.app.inject({
    method: "POST",
    url: `${harness.base}/token`,
    headers: {
      "content-type": "application/x-www-form-urlencoded",
      authorization: basic(client.clientId, client.clientSecret),
    },
    payload: new URLSearchParams({
      grant_type: "client_credentials",
      ...values,
    }).toString(),
  });

export async function assignTestResource(h: Harness, name: string) {
  const token = await administratorToken(h);
  const id = String(claims(token).sub);
  const res = await h.app.inject({ method: "PUT", url: h.base + "/v1/resources/" + name + "/access/" + id,
    headers: { authorization: "Bearer " + token } });
  assert.equal(res.statusCode, 200, res.body);
}
