import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { test } from "node:test";
import {
  API,
  authorizationUrl,
  browser,
  claims,
  CLIENT,
  connectCode,
  detail,
  exchange,
  ISSUER,
  openConsent,
  part,
  redeem,
  refresh,
  selectionForm,
  start,
  TYPE,
  VERIFIER,
  WEB_REDIRECT,
} from "./selection-support.js";

// docs/conformance.md maps each requirement to one of these tests.

test("RFC 8414: metadata is served at the issuer's well-known addresses and matches it", async (t) => {
  const { app } = await start(t);
  const addresses = [
    "/.well-known/oauth-authorization-server/identity",
    "/.well-known/openid-configuration/identity",
    "/identity/.well-known/openid-configuration",
  ];
  for (const url of addresses) {
    const response = await app.inject({ url });
    assert.equal(response.statusCode, 200, url);
    const metadata = response.json();
    assert.equal(metadata.issuer, ISSUER);
    for (const name of ["authorization_endpoint", "token_endpoint", "jwks_uri", "revocation_endpoint"])
      assert.ok(String(metadata[name]).startsWith(`${ISSUER}/`), `${url} ${name}`);
    assert.deepEqual(metadata.response_types_supported, ["code"]);
    assert.deepEqual(metadata.code_challenge_methods_supported, ["S256"]);
    assert.equal(metadata.authorization_response_iss_parameter_supported, true);
    assert.deepEqual(metadata.authorization_details_types_supported, [TYPE]);
    assert.equal(metadata.grant_types_supported.includes("password"), false);
    assert.equal(metadata.grant_types_supported.includes("implicit"), false);
  }
});

test("RFC 9207: every authorization response names the issuer", async (t) => {
  const { app } = await start(t);
  const page = browser(app);
  const consent = await openConsent(page, authorizationUrl());
  const confirmed = await page.request(`${consent.url}/confirm`, selectionForm(consent.response.body, { "folder-1": "read" }));
  const success = await page.request(String(confirmed.headers.location));
  const granted = new URL(String(success.headers.location)).searchParams;
  assert.ok(granted.get("code"));
  assert.deepEqual([granted.get("iss"), granted.get("state")], [ISSUER, "s"]);
  const refused = await app.inject({ url: authorizationUrl({ code_challenge_method: "plain" }) });
  const location = new URL(String(refused.headers.location));
  assert.deepEqual(
    [location.origin + location.pathname, location.searchParams.get("error"), location.searchParams.get("iss"), location.searchParams.get("state")],
    [WEB_REDIRECT, "invalid_request", ISSUER, "s"],
  );
});

test("RFC 7636 and 9700: a code is bound to its verifier, client and redirect URI", async (t) => {
  const { app } = await start(t);
  const page = browser(app);
  for (const values of [{ code_challenge: undefined, code_challenge_method: undefined }, { code_challenge_method: "plain" }]) {
    const refused = await app.inject({ url: authorizationUrl(values) });
    assert.equal(new URL(String(refused.headers.location)).searchParams.get("error"), "invalid_request");
  }
  const foreign = await app.inject({ url: authorizationUrl({ redirect_uri: `${WEB_REDIRECT}/more` }) });
  assert.equal(foreign.statusCode, 400);
  assert.equal(foreign.headers.location, undefined, "an unknown redirect URI is never followed");
  for (const wrong of [{ code_verifier: "w".repeat(64) }, { redirect_uri: `${WEB_REDIRECT}?x=1` }, { client_id: "another" }]) {
    const code = await connectCode(page, { "folder-1": "read" });
    const refused = await exchange(app, code, wrong);
    assert.ok(refused.statusCode === 400 || refused.statusCode === 401, refused.body);
    assert.equal(refused.json().access_token, undefined);
  }
  const code = await connectCode(page, { "folder-1": "read" });
  const without = await redeem(app, { grant_type: "authorization_code", code, redirect_uri: WEB_REDIRECT, resource: API });
  assert.equal(without.json().error, "invalid_grant");
});

test("RFC 9700: reusing a code or a refresh token ends the connection", async (t) => {
  const { app } = await start(t);
  const page = browser(app);
  const code = await connectCode(page, { "folder-1": "read" });
  const first = await exchange(app, code);
  assert.equal(first.statusCode, 200, first.body);
  assert.equal((await exchange(app, code)).json().error, "invalid_grant");
  assert.equal((await refresh(app, first.json().refresh_token)).json().error, "invalid_grant");

  const other = await exchange(app, await connectCode(page, { "folder-2": "read" }));
  const rotated = await refresh(app, other.json().refresh_token);
  assert.notEqual(rotated.json().refresh_token, other.json().refresh_token);
  assert.equal((await refresh(app, other.json().refresh_token)).json().error, "invalid_grant");
  assert.equal((await refresh(app, rotated.json().refresh_token)).json().error, "invalid_grant");
});

test("RFC 7009: revoking a refresh token ends its connection and unknown tokens are no error", async (t) => {
  const { app } = await start(t);
  const page = browser(app);
  const revoke = (token: string) => app.inject({
    method: "POST",
    url: "/identity/token/revocation",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    payload: new URLSearchParams({ client_id: CLIENT, token, token_type_hint: "refresh_token" }).toString(),
  });
  const ended = (await exchange(app, await connectCode(page, { "folder-1": "read" }))).json();
  const kept = (await exchange(app, await connectCode(page, { "folder-2": "read" }))).json();
  assert.equal((await revoke(ended.refresh_token)).statusCode, 200);
  assert.equal((await revoke("unknown")).statusCode, 200);
  assert.equal((await refresh(app, ended.refresh_token)).json().error, "invalid_grant");
  assert.equal((await refresh(app, kept.refresh_token)).statusCode, 200);
});

test("RFC 9068 and 8707: an access token has the required type and claims for one resource", async (t) => {
  const { app } = await start(t);
  const response = await exchange(app, await connectCode(browser(app), { "folder-1": "read" }));
  assert.match(String(response.headers["cache-control"]), /no-store/u);
  assert.equal(response.json().token_type, "Bearer");
  const token = response.json().access_token as string;
  assert.equal(part(token, 0)["typ"], "at+jwt");
  assert.equal(part(token, 0)["alg"], "RS256");
  const body = claims(token);
  assert.equal(body["iss"], ISSUER);
  assert.equal(body["aud"], API, "exactly one audience");
  assert.equal(body["sub"], "user-1");
  assert.equal(body["client_id"], CLIENT);
  for (const name of ["exp", "iat"]) assert.equal(typeof body[name], "number", name);
  for (const name of ["jti", "scope"]) assert.equal(typeof body[name], "string", name);
  assert.equal(Number(body["exp"]) - Number(body["iat"]), response.json().expires_in);
});

test("RFC 9396: the token response and the access token show the same granted details", async (t) => {
  const { app } = await start(t);
  const first = await exchange(app, await connectCode(browser(app), { "folder-1": "write" }));
  for (const response of [first, await refresh(app, first.json().refresh_token)]) {
    assert.deepEqual(response.json().authorization_details, [detail("folder-1", ["read", "write"])]);
    assert.deepEqual(claims(response.json().access_token)["authorization_details"], response.json().authorization_details);
  }
});

test("docs/conformance.md names only tests that exist", async () => {
  const root = new URL("../../../../", import.meta.url);
  const titles = new Set<string>();
  for (const directory of ["packages/identity-oidc/test/", "packages/token-validation/test/", "apps/server/test/"])
    for (const file of await readdir(new URL(directory, root)))
      if (file.endsWith(".test.ts"))
        for (const [, title] of (await readFile(new URL(directory + file, root), "utf8")).matchAll(/^test\("([^"]+)"/gmu))
          titles.add(title ?? "");
  const table = await readFile(new URL("docs/conformance.md", root), "utf8");
  const named = [...table.matchAll(/“([^”]+)”/gu)].map(([, title]) => title ?? "");
  assert.ok(named.length > 20);
  assert.deepEqual(named.filter((title) => !titles.has(title)), []);
});
