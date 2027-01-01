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

test("connections end after 30 days without use and after one year at most", () => {
  const load = (environment: Record<string, string>) =>
    loadConfig({ IDENTITY_ISSUER: "https://id.example.test/", ...environment });
  const defaults = load({});
  assert.equal(defaults.refreshTokenTtlSeconds, 30 * 24 * 60 * 60);
  assert.equal(defaults.grantTtlSeconds, 365 * 24 * 60 * 60);

  const custom = load({
    IDENTITY_REFRESH_TOKEN_TTL_SECONDS: "3600",
    IDENTITY_GRANT_TTL_SECONDS: "3600",
  });
  assert.equal(custom.refreshTokenTtlSeconds, 3_600);
  assert.equal(custom.grantTtlSeconds, 3_600);

  // Also when only one of the two is set.
  for (const environment of [
    { IDENTITY_GRANT_TTL_SECONDS: "604800" },
    { IDENTITY_REFRESH_TOKEN_TTL_SECONDS: "7200", IDENTITY_GRANT_TTL_SECONDS: "3600" },
  ])
    assert.throws(() => load(environment), (error: unknown) =>
      error instanceof ConfigurationError &&
      /IDENTITY_GRANT_TTL_SECONDS.*IDENTITY_REFRESH_TOKEN_TTL_SECONDS/u.test(error.message));
});

test("invalid configuration is rejected with a clear error", () => {
  const invalid: Record<string, string>[] = [
    { IDENTITY_STORAGE: "mongodb" },
    { IDENTITY_ALLOW_DYNAMIC_REGISTRATION: "yes" },
    { IDENTITY_NATIVE_REDIRECT_SCHEMES: "https" },
    { IDENTITY_BOOTSTRAP_TOKEN_SHA256: "short" },
    { IDENTITY_GRANT_TTL_SECONDS: "1y" },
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
    { IDENTITY_REFRESH_TOKEN_TTL_SECONDS: String(90 * 24 * 60 * 60) },
  ])
    assert.doesNotThrow(() => loadConfig({ IDENTITY_ISSUER: "https://id.example.test/", ...environment }));
});
