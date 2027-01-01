import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  ADMIN,
  clientCredentials,
  environmentFor,
  signIn,
  start,
  temporaryDirectory,
} from "./support.js";

const CLI = fileURLToPath(new URL("../src/admin.js", import.meta.url));

const setUp = async (
  t: Parameters<typeof start>[0],
  extra: Record<string, string> = {},
) => {
  const directory = await temporaryDirectory(t);
  const issuer = "https://id.example.test";
  const environment = environmentFor(directory, issuer, extra);
  const idctl = (args: readonly string[], input = "") =>
    spawnSync(process.execPath, ["--no-warnings", CLI, ...args], {
      env: { PATH: process.env.PATH ?? "", ...environment },
      input,
      encoding: "utf8",
    });
  const json = <T>(args: readonly string[], input = ""): T => {
    const result = idctl(args, input);
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout) as T;
  };
  json(["bootstrap-admin", "--login", ADMIN.login, "--name", ADMIN.displayName], `${ADMIN.password}\n`);
  /** Runs a command as the administrator. */
  const admin = <T>(...args: readonly string[]): T => json<T>([...args, "--as", ADMIN.login]);
  return { directory, issuer, idctl, json, admin };
};

test("idctl sets up an administrator and a machine client without a browser", async (t) => {
  const { directory, issuer, idctl, json, admin } = await setUp(t);
  const second = idctl(
    ["bootstrap-admin", "--login", "other@example.test", "--name", "Other"],
    `${ADMIN.password}\n`,
  );
  assert.equal(second.status, 1, second.stdout);

  admin("resource", "add", "--name", "orders", "--url", "https://orders.example.test/api",
    "--audience", "orders-api", "--scopes", "orders:read,orders:write");
  const resources = admin<{ name: string }[]>("resource", "list");
  assert.deepEqual(resources.map((resource) => resource.name), ["identity-management", "orders"]);

  const account = json<{ id: string }>([
    "service-account", "add", "--name", "Importer", "--as", ADMIN.login,
  ]);
  const client = json<{ clientId: string; clientSecret: string }>([
    "client", "add", "--service-account", account.id, "--name", "importer",
    "--resource", "orders", "--scopes", "orders:read", "--as", ADMIN.login,
  ]);
  const missingActor = idctl(["user", "list"]);
  assert.equal(missingActor.status, 2);
  const hashed = json<{ secret: string; secretHash: string }>(["hash-secret", "--generate"]);
  assert.match(hashed.secretHash, /^sha256:[A-Za-z0-9_-]{43}$/u);
  const person = json<{ setupCredential: string }>([
    "user", "add", "--login", "grace@example.test", "--name", "Grace", "--as", ADMIN.login,
  ]);
  assert.ok(person.setupCredential.length > 20);

  // The running server honours what the tool wrote.
  const harness = await start(t, { issuer, directory });
  const issued = await clientCredentials(harness, client, {
    resource: "https://orders.example.test/api",
    scope: "orders:read",
  });
  assert.equal(issued.statusCode, 200, issued.body);

  const request = { resource: "https://orders.example.test/api", scope: "orders:read" };
  // Disabling is reversible: the clients stay, but get no tokens meanwhile.
  admin("service-account", "disable", "--service-account", account.id);
  assert.equal((await clientCredentials(harness, client, request)).statusCode, 400);
  assert.notEqual((await clientCredentials(harness, client, {})).statusCode, 200);
  assert.equal(admin<unknown[]>("client", "list", "--service-account", account.id).length, 1);
  admin("service-account", "enable", "--service-account", account.id);
  assert.equal((await clientCredentials(harness, client, request)).statusCode, 200);
  assert.deepEqual(
    admin<{ id: string }[]>("service-account", "list").map(({ id }) => id), [account.id],
  );

  json(["client", "revoke", "--client", client.clientId, "--as", ADMIN.login]);
  const afterRevocation = await clientCredentials(harness, client, {
    resource: "https://orders.example.test/api",
    scope: "orders:read",
  });
  assert.notEqual(afterRevocation.statusCode, 200, afterRevocation.body);
});

test("idctl registers applications the running server accepts", async (t) => {
  const { directory, issuer, idctl, admin } = await setUp(t);
  const harness = await start(t, { issuer, directory });
  const redirectUri = "https://wiki.example.test/callback";
  const login = (clientSecret?: string) => signIn(harness, {
    clientId: "wiki", redirectUri, scope: "openid",
    ...(clientSecret === undefined ? {} : { clientSecret }),
  });
  const added = admin<{ clientSecret: string; confidential: boolean }>(
    "application", "add", "--client-id", "wiki", "--name", "Wiki", "--confidential",
    "--redirect-uri", redirectUri, "--redirect-uri", "https://wiki.example.test/other",
    "--post-logout-redirect-uri", "https://wiki.example.test/",
  );
  assert.equal(added.confidential, true);
  assert.ok((await login(added.clientSecret)).id_token);
  const rotated = admin<{ clientSecret: string }>("application", "rotate", "--client-id", "wiki");
  await assert.rejects(login(added.clientSecret));
  assert.ok((await login(rotated.clientSecret)).id_token);

  const updated = admin<Record<string, unknown>>(
    "application", "update", "--client-id", "wiki", "--name", "Team wiki", "--public",
    "--redirect-uri", redirectUri, "--no-post-logout-redirect-uris",
  );
  assert.deepEqual(
    [updated.name, updated.confidential, updated.redirectUris, updated.postLogoutRedirectUris],
    ["Team wiki", false, [redirectUri], []],
  );
  assert.ok((await login()).id_token);
  const listed = idctl(["application", "list", "--as", ADMIN.login]).stdout;
  assert.match(listed, /Team wiki/u);
  assert.doesNotMatch(listed, /sha256:|clientSecret/u);

  const logo = join(directory, "logo.png");
  const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9ZlWQAAAAASUVORK5CYII=";
  await writeFile(logo, Buffer.from(png, "base64"));
  const branding = (...args: string[]) => admin("application", "branding", "--client-id", "wiki", ...args);
  assert.deepEqual(branding("--logo", logo), { logoPngBase64: png });
  assert.deepEqual(branding("--accent-color", "#285A46"), { logoPngBase64: png, accentColor: "#285A46" });
  assert.equal(idctl(["application", "branding", "--client-id", "wiki", "--accent-color", "red", "--as", ADMIN.login]).status, 1);
  assert.deepEqual(branding("--reset"), {});

  // Mistyped options are refused instead of being ignored.
  assert.equal(idctl(["application", "update", "--client-id", "wiki", "--redirect-url", redirectUri, "--as", ADMIN.login]).status, 2);
  assert.equal(idctl(["application", "update", "--client-id", "wiki", "--as", ADMIN.login]).status, 2);
  assert.equal(idctl(["constructor"]).status, 2);
});

test("idctl changes resources, people and the administrator role, and reads the audit log", async (t) => {
  const { directory, issuer, idctl, admin } = await setUp(t);
  admin("resource", "add", "--name", "orders", "--url", "https://orders.example.test/api", "--scopes", "a,b");
  const resource = admin<Record<string, unknown>>(
    "resource", "update", "--name", "orders", "--service-account-scopes", "", "--dynamic-client-scopes", "a",
  );
  assert.deepEqual([resource.scopes, resource.serviceAccountScopes, resource.dynamicClientScopes], [["a", "b"], [], ["a"]]);

  const details = { type: "https://orders.example.test/region", optionsUrl: "https://orders.example.test/options" };
  const selecting = admin<Record<string, unknown>>(
    "resource", "update", "--name", "orders",
    "--authorization-details-type", details.type, "--authorization-options-url", details.optionsUrl,
  );
  assert.deepEqual([selecting.authorizationDetails, selecting.scopes], [details, ["a", "b"]]);
  const half = ["resource", "update", "--name", "orders", "--as", ADMIN.login, "--authorization-details-type", details.type];
  assert.equal(idctl(half).status, 2);
  assert.equal(idctl([...half, "--no-authorization-details"]).status, 2);
  assert.equal("authorizationDetails" in admin<object>("resource", "update", "--name", "orders", "--no-authorization-details"), false);

  const last = idctl(["user", "demote", "--login", ADMIN.login, "--as", ADMIN.login]);
  assert.equal(last.status, 1, last.stdout);
  const added = admin<{ setupCredential: string }>("user", "add", "--login", "grace@example.test", "--name", "Grace");
  const { setupCredential } = admin<{ setupCredential: string }>("user", "setup", "--login", "grace@example.test");
  assert.notEqual(setupCredential, added.setupCredential);
  const harness = await start(t, { issuer, directory });
  await harness.server.identity.lifecycle.redeemCredential({ credential: setupCredential, password: ADMIN.password });
  admin("user", "update", "--login", "grace@example.test", "--new-login", "hopper@example.test", "--name", "Grace Hopper");
  const refused = idctl(["user", "list", "--as", "hopper@example.test"]);
  assert.equal(refused.status, 2, refused.stdout);
  const show = () => admin<Record<string, unknown>>("user", "show", "--login", "hopper@example.test");
  admin("user", "promote", "--login", "hopper@example.test");
  assert.deepEqual([show().displayName, show().administrator], ["Grace Hopper", true]);
  admin("user", "demote", "--login", "hopper@example.test");
  assert.equal(show().administrator, false);

  assert.deepEqual(admin("connection", "list", "--login", "hopper@example.test"), []);
  assert.equal(idctl(["connection", "end", "--login", "hopper@example.test", "--connection", "unknown", "--as", ADMIN.login]).status, 1);

  const events = admin<{ type: string }[]>("audit", "list", "--limit", "2");
  assert.deepEqual(events.map(({ type }) => type), ["identity.administrator.revoked", "identity.administrator.assigned"]);
});

test("idctl lists more than one page of people", async (t) => {
  const { directory, issuer, admin } = await setUp(t);
  const { lifecycle } = (await start(t, { issuer, directory })).server.identity;
  const [owner] = admin<{ id: string }[]>("user", "list");
  assert.ok(owner);
  for (let index = 0; index < 205; index += 1)
    await lifecycle.createPendingUser({
      actorId: owner.id as never, login: `person${index}@example.test`, displayName: `Person ${index}`,
    });
  assert.equal(admin<unknown[]>("user", "list").length, 206);
});

test("idctl rotates the signing key across server restarts", async (t) => {
  const { directory, issuer, idctl, json, admin } = await setUp(t, {
    IDENTITY_SIGNING_KEY_STAGING_SECONDS: "0",
  });
  assert.equal(idctl(["signing-key", "stage"]).status, 1, "no key ring exists yet");
  admin("resource", "add", "--name", "orders", "--url", "https://orders.example.test/api", "--scopes", "orders:read");
  const account = admin<{ id: string }>("service-account", "add", "--name", "Importer");
  const client = admin<{ clientId: string; clientSecret: string }>(
    "client", "add", "--service-account", account.id, "--name", "importer",
    "--resource", "orders", "--scopes", "orders:read",
  );
  /** Restarts the server: which keys does it publish, and which one signs? */
  const restart = async () => {
    const harness = await start(t, { issuer, directory });
    const jwks = (await harness.app.inject(`${harness.base}/jwks`)).json<{ keys: { kid: string }[] }>();
    const issued = await clientCredentials(harness, client, {
      resource: "https://orders.example.test/api", scope: "orders:read",
    });
    const { access_token: token } = issued.json<{ access_token: string }>();
    const header = JSON.parse(Buffer.from(token.split(".")[0] ?? "", "base64url").toString()) as { kid: string };
    await harness.server.close();
    return { published: jwks.keys.map(({ kid }) => kid).sort(), signer: header.kid };
  };
  type Keys = { kid: string; status: string }[];
  const kid = (keys: Keys, status: string) => keys.find((key) => key.status === status)?.kid ?? "";

  const { signer: first } = await restart();
  assert.deepEqual(json<Keys>(["signing-key", "list"]).map(({ status }) => status), ["active"]);
  assert.equal(idctl(["signing-key", "activate"]).status, 2);
  assert.equal(idctl(["signing-key", "retire"]).status, 2);

  const staged = idctl(["signing-key", "stage"]);
  assert.equal(staged.status, 0, staged.stderr);
  const output = JSON.parse(staged.stdout) as { keys: Keys; restartRequired: boolean };
  assert.equal(output.restartRequired, true);
  const second = kid(output.keys, "staged");
  const both = [first, second].sort();
  assert.deepEqual(await restart(), { published: both, signer: first });

  json(["signing-key", "activate"]);
  assert.deepEqual(await restart(), { published: both, signer: second });
  const early = idctl(["signing-key", "retire"]);
  assert.equal(early.status, 1);
  assert.match(early.stderr, /^Signing key must remain published/u);

  const path = join(directory, "data", "keys", "signing-key-ring.json");
  const ring = await readFile(path, "utf8");
  await writeFile(path, ring.replace(/"retireAfter": "[^"]+"/u, '"retireAfter": "2026-01-01T00:00:00.000Z"'));
  json(["signing-key", "retire"]);
  assert.deepEqual(await restart(), { published: [second], signer: second });

  const listed = idctl(["signing-key", "list"]).stdout;
  for (const { privateJwk } of (JSON.parse(ring) as { keys: { privateJwk: Record<string, string> }[] }).keys)
    for (const secret of ["d", "p", "q"]) {
      assert.ok(!staged.stdout.includes(privateJwk[secret] as string));
      assert.ok(!listed.includes(privateJwk[secret] as string));
    }
});
