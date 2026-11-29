import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  ADMIN,
  clientCredentials,
  environmentFor,
  start,
  temporaryDirectory,
} from "./support.js";

const CLI = fileURLToPath(new URL("../src/admin.js", import.meta.url));

test("idctl sets up an administrator and a machine client without a browser", async (t) => {
  const directory = await temporaryDirectory(t);
  const issuer = "https://id.example.test";
  const environment = await environmentFor(directory, issuer);
  const idctl = (args: readonly string[], input = "") => {
    const result = spawnSync(process.execPath, ["--no-warnings", CLI, ...args], {
      env: { PATH: process.env.PATH ?? "", ...environment },
      input,
      encoding: "utf8",
    });
    return result;
  };
  const json = <T>(args: readonly string[], input = ""): T => {
    const result = idctl(args, input);
    assert.equal(result.status, 0, result.stderr);
    return JSON.parse(result.stdout) as T;
  };

  json(["bootstrap-admin", "--login", ADMIN.login, "--name", ADMIN.displayName], `${ADMIN.password}\n`);
  const second = idctl(
    ["bootstrap-admin", "--login", "other@example.test", "--name", "Other"],
    `${ADMIN.password}\n`,
  );
  assert.equal(second.status, 1, second.stdout);

  const resources = json<{ name: string }[]>(["resources"]);
  assert.deepEqual(resources.map((resource) => resource.name), ["orders"]);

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

  json(["client", "revoke", "--client", client.clientId, "--as", ADMIN.login]);
  const afterRevocation = await clientCredentials(harness, client, {
    resource: "https://orders.example.test/api",
    scope: "orders:read",
  });
  assert.notEqual(afterRevocation.statusCode, 200, afterRevocation.body);
});
