import assert from "node:assert/strict";
import { once } from "node:events";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { after, before, beforeEach, test } from "node:test";
import {
  KeySourceUnavailableError,
  createAccessTokenValidator,
  type AccessTokenValidator,
} from "@nightmoss-identity/token-validation";
import { SignJWT, generateKeyPair, type CryptoKey } from "jose";
import { loadConfiguration, type GatewayConfiguration } from "../src/config.js";
import { createGateway, type AccessLogEntry } from "../src/gateway.js";

const ISSUER = "https://id.example.com";
const RESOURCE = "https://tool.example.com/mcp";
const METADATA =
  "https://tool.example.com/.well-known/oauth-protected-resource/mcp";

interface Seen {
  method: string;
  url: string;
  headers: IncomingMessage["headers"];
  body: string;
}

let key: CryptoKey;
let foreignKey: CryptoKey;
let upstream: Server;
let gateway: Server;
let configuration: GatewayConfiguration;
let base: string;
let clock = Date.now();
const seen: Seen[] = [];
const logs: AccessLogEntry[] = [];
let respond: (request: Seen, response: ServerResponse) => void;

const listen = async (server: Server): Promise<string> => {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
};

const token = (
  claims: Record<string, unknown> = {},
  options: { key?: CryptoKey; expires?: string; typ?: string } = {},
): Promise<string> =>
  new SignJWT({ client_id: "claude", scope: "browser:use", jti: "t1", ...claims })
    .setProtectedHeader({ alg: "RS256", typ: options.typ ?? "at+jwt" })
    .setIssuer((claims["iss"] as string) ?? ISSUER)
    .setSubject((claims["sub"] as string) ?? "usr_1")
    .setAudience((claims["aud"] as string) ?? RESOURCE)
    .setIssuedAt(Math.floor(Date.now() / 1000) - 10)
    .setExpirationTime(options.expires ?? "5m")
    .sign(options.key ?? key);

const post = async (
  bearer: string | undefined,
  headers: Record<string, string> = {},
  body = '{"jsonrpc":"2.0","id":1,"method":"initialize"}',
): Promise<Response> =>
  fetch(`${base}/mcp`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      accept: "application/json, text/event-stream",
      ...(bearer === undefined ? {} : { authorization: `Bearer ${bearer}` }),
      ...headers,
    },
    body,
  });

before(async () => {
  const pair = await generateKeyPair("RS256");
  key = pair.privateKey;
  foreignKey = (await generateKeyPair("RS256")).privateKey;
  upstream = createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on("data", (chunk: Buffer) => chunks.push(chunk));
    request.on("end", () => {
      const entry = {
        method: request.method ?? "",
        url: request.url ?? "",
        headers: request.headers,
        body: Buffer.concat(chunks).toString(),
      };
      seen.push(entry);
      respond(entry, response);
    });
  });
  const upstreamBase = await listen(upstream);
  configuration = loadConfiguration(
    {
      MCP_GATEWAY_RESOURCE: RESOURCE,
      MCP_GATEWAY_ISSUER: ISSUER,
      MCP_GATEWAY_SCOPES: "browser:use",
      MCP_GATEWAY_UPSTREAM_URL: `${upstreamBase}/mcp`,
      MCP_GATEWAY_UPSTREAM_TOKEN_FILE: "/token",
      MCP_GATEWAY_REQUESTS_PER_MINUTE: "20",
    },
    () => "internal-token\n",
  );
  gateway = createGateway({
    configuration,
    validator: createAccessTokenValidator({
      issuer: ISSUER,
      audiences: [RESOURCE],
      algorithms: ["RS256"],
      keyResolver: async () => pair.publicKey,
    }),
    log: (entry) => logs.push(entry),
    now: () => clock,
    upstreamIdleTimeoutMs: 300,
    expiryGraceMs: 100,
  });
  base = await listen(gateway);
});

beforeEach(() => {
  clock += 61_000;
  seen.length = 0;
  logs.length = 0;
  respond = (_request, response) => {
    response.writeHead(200, { "content-type": "application/json" });
    response.end('{"ok":true}');
  };
});

after(() => {
  for (const server of [gateway, upstream]) {
    server.closeAllConnections();
    server.close();
  }
});

test("publishes protected resource metadata", async () => {
  for (const path of ["/mcp", ""]) {
    const response = await fetch(
      `${base}/.well-known/oauth-protected-resource${path}`,
    );
    assert.equal(response.status, 200);
    assert.deepEqual(await response.json(), {
      resource: RESOURCE,
      resource_name: "tool.example.com",
      authorization_servers: [ISSUER],
      scopes_supported: ["browser:use"],
      bearer_methods_supported: ["header"],
    });
  }
});

test("answers other paths with 404 and never forwards them", async () => {
  const headers = { authorization: `Bearer ${await token()}` };
  for (const path of ["/", "/mcp/", "/mcp/x", "/v1/html", "/json/version", "//mcp"])
    assert.equal((await fetch(base + path, { headers })).status, 404, path);
  assert.equal(seen.length, 0);
});

test("challenges a request without a token", async () => {
  const response = await post(undefined);
  assert.equal(response.status, 401);
  assert.equal(
    response.headers.get("www-authenticate"),
    `Bearer resource_metadata="${METADATA}", scope="browser:use"`,
  );
  assert.equal(seen.length, 0);
});

test("refuses every token that is not for this resource", async () => {
  const refused = {
    "foreign key": await token({}, { key: foreignKey }),
    expired: await token({}, { expires: "-1s" }),
    "wrong issuer": await token({ iss: "https://evil.example.com" }),
    "wrong audience": await token({ aud: "https://other.example.com/mcp" }),
    "ID token": await token({}, { typ: "JWT" }),
    "internal token": "internal-token",
    garbage: "a.b.c",
  };
  for (const [name, value] of Object.entries(refused)) {
    const response = await post(value);
    assert.equal(response.status, 401, name);
    assert.match(
      response.headers.get("www-authenticate") ?? "",
      /^Bearer error="invalid_token", resource_metadata=/u,
      name,
    );
  }
  assert.equal(seen.length, 0);
});

test("answers a missing scope with 403", async () => {
  const response = await post(await token({ scope: "openid" }));
  assert.equal(response.status, 403);
  assert.match(
    response.headers.get("www-authenticate") ?? "",
    /error="insufficient_scope".*scope="browser:use"/u,
  );
  assert.equal(seen.length, 0);
});

test("swaps the token and forwards only known headers", async () => {
  respond = (_request, response) => {
    response.writeHead(200, {
      "content-type": "application/json",
      "set-cookie": "a=b",
      "x-internal": "secret",
      "mcp-session-id": "swap",
    });
    response.end('{"ok":true}');
  };
  const bearer = await token();
  const response = await post(bearer, {
    cookie: "a=b",
    origin: "https://claude.ai",
    "x-forwarded-for": "1.2.3.4",
    "mcp-protocol-version": "2025-11-25",
    "mcp-method": "initialize",
  });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true });
  assert.equal(response.headers.get("mcp-session-id"), "swap");
  assert.equal(response.headers.get("set-cookie"), null);
  assert.equal(response.headers.get("x-internal"), null);
  const [request] = seen;
  assert.ok(request);
  assert.equal(request.url, "/mcp");
  assert.equal(request.headers.authorization, "Bearer internal-token");
  assert.equal(request.headers["mcp-protocol-version"], "2025-11-25");
  assert.equal(request.headers["mcp-method"], "initialize");
  for (const name of ["cookie", "origin", "x-forwarded-for"])
    assert.equal(request.headers[name], undefined, name);
  assert.ok(!JSON.stringify(request).includes(bearer));
  assert.match(request.body, /initialize/u);
});

test("binds a session to the account and client that opened it", async () => {
  respond = (request, response) => {
    if (request.headers["mcp-session-id"] === undefined)
      response.setHeader("mcp-session-id", "s1");
    response.writeHead(request.method === "DELETE" ? 204 : 200);
    response.end();
  };
  const mine = await token();
  const session = { "mcp-session-id": "s1" };
  assert.equal((await post(mine)).status, 200);
  assert.equal((await post(mine, session)).status, 200);
  seen.length = 0;
  assert.equal((await post(await token({ client_id: "chatgpt" }), session)).status, 404);
  assert.equal((await post(await token({ sub: "usr_2" }), session)).status, 404);
  assert.equal((await post(mine, { "mcp-session-id": "unknown" })).status, 404);
  assert.equal(seen.length, 0);
  const closed = await fetch(`${base}/mcp`, {
    method: "DELETE",
    headers: { authorization: `Bearer ${mine}`, ...session },
  });
  assert.equal(closed.status, 204);
  assert.equal((await post(mine, session)).status, 404);
});

test("forgets idle sessions", async () => {
  respond = (_request, response) => {
    response.setHeader("mcp-session-id", "idle");
    response.end();
  };
  const bearer = await token();
  await post(bearer);
  clock += 61 * 60_000;
  assert.equal((await post(bearer, { "mcp-session-id": "idle" })).status, 404);
});

test("streams events as they arrive", async () => {
  let finish = (): void => undefined;
  respond = (_request, response) => {
    response.writeHead(200, { "content-type": "text/event-stream" });
    response.write("data: one\n\n");
    finish = () => response.end("data: two\n\n");
  };
  const response = await post(await token());
  const reader = response.body?.getReader();
  assert.ok(reader);
  const first = await reader.read();
  assert.equal(Buffer.from(first.value ?? []).toString(), "data: one\n\n");
  finish();
  const second = await reader.read();
  assert.equal(Buffer.from(second.value ?? []).toString(), "data: two\n\n");
});

test("ends a stream when its token expires", async () => {
  const closed = Promise.withResolvers<void>();
  respond = (_request, response) => {
    response.writeHead(200, { "content-type": "text/event-stream" });
    const timer = setInterval(() => response.write(": ping\n\n"), 50);
    response.on("close", () => {
      clearInterval(timer);
      closed.resolve();
    });
  };
  const response = await post(await token({}, { expires: "2s" }));
  assert.equal(response.status, 200);
  await assert.rejects(response.text());
  await closed.promise;
});

test("answers 401 when the token expires before the upstream does", async () => {
  respond = (_request, response) => {
    // Keeps the connection busy without completing the response headers.
    const timer = setInterval(() => response.writeProcessing(), 50);
    response.on("close", () => clearInterval(timer));
  };
  const response = await post(await token({}, { expires: "2s" }));
  assert.equal(response.status, 401);
  assert.match(
    response.headers.get("www-authenticate") ?? "",
    /error="invalid_token"/u,
  );
});

test("cancels the upstream request when the client goes away", async () => {
  const closed = Promise.withResolvers<void>();
  const started = Promise.withResolvers<void>();
  respond = (_request, response) => {
    response.on("close", () => closed.resolve());
    started.resolve();
  };
  const controller = new AbortController();
  const pending = fetch(`${base}/mcp`, {
    method: "POST",
    headers: { authorization: `Bearer ${await token()}` },
    body: "{}",
    signal: controller.signal,
  });
  await started.promise;
  controller.abort();
  await assert.rejects(pending);
  await closed.promise;
});

test("reports a refused internal token as 502, not as a sign-in problem", async () => {
  respond = (_request, response) => {
    response.writeHead(401, { "www-authenticate": "Bearer" });
    response.end();
  };
  const response = await post(await token());
  assert.equal(response.status, 502);
  assert.equal(response.headers.get("www-authenticate"), null);
});

test("gives up on a silent upstream", async () => {
  respond = () => undefined;
  assert.equal((await post(await token())).status, 504);
});

test("refuses large and compressed bodies and other methods", async () => {
  const bearer = await token();
  assert.equal((await post(bearer, {}, "x".repeat(2 * 1024 * 1024 + 1))).status, 413);
  assert.equal((await post(bearer, { "content-encoding": "gzip" })).status, 415);
  const put = await fetch(`${base}/mcp`, {
    method: "PUT",
    headers: { authorization: `Bearer ${bearer}` },
  });
  assert.equal(put.status, 405);
  assert.equal(seen.length, 0);
});

test("limits requests per account and client", async () => {
  const bearer = await token({ client_id: "busy" });
  for (let index = 0; index < 20; index += 1)
    assert.equal((await post(bearer)).status, 200);
  const limited = await post(bearer);
  assert.equal(limited.status, 429);
  assert.equal(limited.headers.get("retry-after"), "10");
  assert.equal((await post(await token())).status, 200);
});

test("limits an account across all of its clients", async () => {
  for (let index = 0; index < 80; index += 1) {
    const bearer = await token({ sub: "usr_many", client_id: `c${index % 8}` });
    assert.equal((await post(bearer)).status, 200);
  }
  const another = await token({ sub: "usr_many", client_id: "fresh" });
  assert.equal((await post(another)).status, 429);
  assert.equal((await post(await token())).status, 200);
});

test("logs who and what happened, but no secrets or content", async () => {
  const bearer = await token();
  await post(bearer, {}, '{"private":"content"}');
  await post(undefined);
  while (logs.length < 2) await new Promise((resolve) => setTimeout(resolve, 5));
  const [allowed, refused] = logs;
  assert.equal(allowed?.status, 200);
  assert.equal(allowed?.subject, "usr_1");
  assert.equal(allowed?.clientId, "claude");
  assert.equal(refused?.status, 401);
  assert.equal(refused?.subject, undefined);
  const text = JSON.stringify(logs);
  for (const secret of [bearer, "internal-token", "content"])
    assert.ok(!text.includes(secret));
});

const nextLog = async (): Promise<AccessLogEntry> => {
  while (logs.length === 0) await new Promise((resolve) => setTimeout(resolve, 5));
  return logs.shift() as AccessLogEntry;
};

/** Sends one request through a gateway whose token validation always fails. */
const postWithFailingValidator = async (error: Error): Promise<Response> => {
  const validateBearer: AccessTokenValidator["validateBearer"] = async () => {
    throw error;
  };
  const failing = createGateway({
    configuration,
    validator: { validate: validateBearer, validateBearer },
    log: (entry) => logs.push(entry),
  });
  try {
    return await fetch(`${await listen(failing)}/mcp`, { method: "POST", body: "{}" });
  } finally {
    failing.closeAllConnections();
    failing.close();
  }
};

test("answers 503 without a challenge when the signing keys cannot be loaded", async () => {
  const refused = Object.assign(new Error("connect https://id.example.com/jwks"), {
    code: "ECONNREFUSED",
  });
  const response = await postWithFailingValidator(
    new KeySourceUnavailableError({ cause: new TypeError("fetch failed", { cause: refused }) }),
  );
  assert.equal(response.status, 503);
  assert.equal(response.headers.get("www-authenticate"), null);
  assert.equal(response.headers.get("retry-after"), "10");
  const entry = await nextLog();
  assert.equal(entry.status, 503);
  assert.equal(entry.failure?.reason, "signing_keys_unavailable");
  assert.deepEqual(
    entry.failure?.causes?.map(({ type, code }) => [type, code]),
    [
      ["KeySourceUnavailableError", undefined],
      ["TypeError", undefined],
      ["Error", "ECONNREFUSED"],
    ],
  );
  assert.ok(!JSON.stringify(entry).includes("id.example.com"));
});

test("logs where an internal error happened, but not its message", async () => {
  const response = await postWithFailingValidator(new RangeError("secret-value"));
  assert.equal(response.status, 500);
  assert.deepEqual(await response.json(), { error: "internal_error" });
  const entry = await nextLog();
  assert.equal(entry.status, 500);
  assert.equal(entry.failure?.reason, "internal_error");
  assert.match(entry.failure?.causes?.[0]?.stack ?? "", /^RangeError\n\s+at .*gateway\.test/u);
  assert.ok(!JSON.stringify(entry).includes("secret-value"));
});

test("logs why the upstream did not answer", async () => {
  const bearer = await token();
  respond = (_request, response) => {
    response.writeHead(403);
    response.end("secret-value");
  };
  assert.equal((await post(bearer)).status, 502);
  assert.equal((await nextLog()).failure?.reason, "upstream_refused_credential");

  respond = (_request, response) => response.destroy();
  assert.equal((await post(bearer)).status, 502);
  const { failure } = await nextLog();
  assert.equal(failure?.reason, "upstream_failed");
  assert.equal(failure?.causes?.[0]?.code, "ECONNRESET");

  respond = () => undefined;
  assert.equal((await post(bearer)).status, 504);
  assert.equal((await nextLog()).failure?.reason, "upstream_timeout");

  respond = (_request, response) => {
    response.setHeader("mcp-session-id", "taken");
    response.end();
  };
  assert.equal((await post(bearer)).status, 200);
  assert.equal((await nextLog()).failure, undefined);
  assert.equal((await post(await token({ sub: "usr_2" }))).status, 503);
  assert.equal((await nextLog()).failure?.reason, "session_refused");
});

test("does not log a failure when the client goes away", async () => {
  const started = Promise.withResolvers<void>();
  respond = () => started.resolve();
  const controller = new AbortController();
  const pending = fetch(`${base}/mcp`, {
    method: "POST",
    headers: { authorization: `Bearer ${await token()}` },
    body: "{}",
    signal: controller.signal,
  });
  await started.promise;
  controller.abort();
  await assert.rejects(pending);
  const entry = await nextLog();
  assert.equal(entry.status, 499);
  assert.equal(entry.failure, undefined);
});
