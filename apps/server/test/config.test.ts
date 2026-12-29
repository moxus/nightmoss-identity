import assert from "node:assert/strict";
import { test } from "node:test";
import { ConfigurationError, loadConfig } from "../src/config.js";

test("defaults are closed: no self-registration, loopback listener", () => {
  const config = loadConfig({ IDENTITY_ISSUER: "https://id.example.test/" });
  assert.equal(config.issuer, "https://id.example.test");
  assert.equal(config.allowDynamicRegistration, false);
  assert.equal(config.allowClientMetadataDocuments, false);
  assert.equal(config.http.host, "127.0.0.1");
  assert.equal(config.storage.adapter, "sqlite");
});

test("invalid configuration is rejected with a clear error", () => {
  const invalid: Record<string, string>[] = [
    { IDENTITY_STORAGE: "mongodb" },
    { IDENTITY_ALLOW_DYNAMIC_REGISTRATION: "yes" },
    { IDENTITY_NATIVE_REDIRECT_SCHEMES: "https" },
    { IDENTITY_BOOTSTRAP_TOKEN_SHA256: "short" },
  ];
  for (const environment of invalid)
    assert.throws(
      () => loadConfig({ IDENTITY_ISSUER: "https://id.example.test/", ...environment }),
      ConfigurationError,
      JSON.stringify(environment),
    );
  assert.throws(() => loadConfig({}), ConfigurationError);
});

test("settings accepted by earlier versions still start", () => {
  for (const environment of [
    { IDENTITY_REFRESH_TOKEN_RETRY_GRACE_SECONDS: "60" },
    { IDENTITY_NATIVE_REDIRECT_SCHEMES: "ftp" },
  ])
    assert.doesNotThrow(() => loadConfig({ IDENTITY_ISSUER: "https://id.example.test/", ...environment }));
});
