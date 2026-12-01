import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { temporaryDirectory } from "./support.js";
import { test } from "node:test";
import { ConfigurationError, loadConfig } from "../src/config.js";

const load = (file: unknown, environment: Record<string, string> = {}) =>
  loadConfig(
    {
      IDENTITY_ISSUER: "https://id.example.test/",
      IDENTITY_CONFIG_FILE: "identity.json",
      ...environment,
    },
    () => JSON.stringify(file),
  );

test("defaults are closed: no self-registration, loopback listener", () => {
  const config = loadConfig({ IDENTITY_ISSUER: "https://id.example.test/" });
  assert.equal(config.issuer, "https://id.example.test");
  assert.equal(config.allowDynamicRegistration, false);
  assert.equal(config.allowClientMetadataDocuments, false);
  assert.equal(config.http.host, "127.0.0.1");
  assert.equal(config.storage.adapter, "sqlite");
  assert.deepEqual(config.resources, []);
});

test("a resource defaults its audience and service-account scopes", () => {
  const [resource] = load({
    resources: [
      { name: "orders", resource: "https://orders.example.test", scopes: ["a", "b"] },
    ],
  }).resources;
  assert.equal(resource?.audience, "https://orders.example.test");
  assert.deepEqual(resource?.serviceAccountScopes, ["a", "b"]);
  assert.deepEqual(resource?.dynamicClientScopes, []);
});

test("invalid configuration is rejected with a clear error", () => {
  const invalid: [unknown, Record<string, string>?][] = [
    [{ unknown: true }],
    [{ resources: [{ name: "Orders", resource: "https://o.test", scopes: ["a"] }] }],
    [{ resources: [{ name: "o", resource: "not a url", scopes: ["a"] }] }],
    [{ resources: [{ name: "o", resource: "https://o.test", scopes: ["openid"] }] }],
    [
      {
        resources: [
          {
            name: "o",
            resource: "https://o.test",
            scopes: ["a"],
            serviceAccountScopes: ["b"],
          },
        ],
      },
    ],
    [{ clients: [{ clientId: "svc_x", redirectUris: ["https://a.test/cb"] }] }],
    [{ clients: [{ clientId: "app", redirectUris: [] }] }],
    [
      {
        clients: [
          { clientId: "app", redirectUris: ["https://a.test/cb"], secretHash: "plain" },
        ],
      },
    ],
    [{}, { IDENTITY_STORAGE: "mongodb" }],
    [{}, { IDENTITY_ALLOW_DYNAMIC_REGISTRATION: "yes" }],
    [{}, { IDENTITY_NATIVE_REDIRECT_SCHEMES: "https" }],
    [{}, { IDENTITY_BOOTSTRAP_TOKEN_SHA256: "short" }],
  ];
  for (const [file, environment] of invalid)
    assert.throws(() => load(file, environment), ConfigurationError, JSON.stringify(file));
  assert.throws(() => loadConfig({}), ConfigurationError);
});

test("operator branding loads local PNGs relative to the config file", async (t) => {
  const directory = await temporaryDirectory(t);
  const filename = join(directory, "identity.json");
  const png = Buffer.from("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAusB9Y9ZlWQAAAAASUVORK5CYII=", "base64");
  await writeFile(join(directory, "wiki.png"), png);
  await writeFile(filename, JSON.stringify({ loginBranding: { wiki: { accentColor: "#215644", logoAsset: "wiki.png" } } }));
  const config = loadConfig({ IDENTITY_ISSUER: "https://id.example.test", IDENTITY_CONFIG_FILE: filename });
  assert.deepEqual(config.loginBranding?.get("wiki"), { accentColor: "#215644", logoPng: png });
  for (const entry of [
    { accentColor: "#fff; color:red" }, { logoAsset: "../wiki.png" },
    { logoAsset: "https://example.test/wiki.png" }, { css: "body{}" }, { logoAsset: "missing.png" },
  ]) assert.throws(() => load({ loginBranding: { wiki: entry } }), ConfigurationError);
});
