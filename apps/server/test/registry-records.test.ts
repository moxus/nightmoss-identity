import assert from "node:assert/strict";
import { test } from "node:test";
import { IdentityServiceError } from "@nightmoss-identity/identity-services";
import { parseApplication, parseResource } from "../src/registry-records.js";

test("a resource defaults its audience and service-account scopes", () => {
  const resource = parseResource({
    name: "orders", resource: "https://orders.example.test", scopes: ["a", "b"],
  });
  assert.equal(resource.audience, "https://orders.example.test");
  assert.deepEqual(resource.serviceAccountScopes, ["a", "b"]);
  assert.deepEqual(resource.dynamicClientScopes, []);
});

test("authorization details need a type and an HTTPS options URL", () => {
  const source = { name: "o", resource: "https://o.test", scopes: ["a"] };
  const details = { type: "https://o.test/folder", optionsUrl: "https://o.test/options" };
  assert.deepEqual(parseResource({ ...source, authorizationDetails: details }).authorizationDetails, details);
  assert.equal("authorizationDetails" in parseResource({ ...source, authorizationDetails: null }), false);
  const loopback = { ...details, optionsUrl: "http://127.0.0.1:4000/options" };
  assert.deepEqual(parseResource({ ...source, authorizationDetails: loopback }, true).authorizationDetails, loopback);
  for (const authorizationDetails of [
    loopback, "folder", [details], {}, { type: details.type }, { optionsUrl: details.optionsUrl },
    { ...details, type: "two words" }, { ...details, type: 1 }, { ...details, extra: true },
    { ...details, optionsUrl: "http://o.test/options" }, { ...details, optionsUrl: "https://a:b@o.test/options" },
  ])
    assert.throws(() => parseResource({ ...source, authorizationDetails }), IdentityServiceError, JSON.stringify(authorizationDetails));
});

test("invalid resources and applications are rejected", () => {
  for (const resource of [
    { name: "Orders", resource: "https://o.test", scopes: ["a"] },
    { name: "o", resource: "not a url", scopes: ["a"] },
    { name: "o", resource: "https://o.test", scopes: [] },
    { name: "o", resource: "https://o.test", scopes: ["openid"] },
    { name: "o", resource: "https://o.test", scopes: ["a"], serviceAccountScopes: ["b"] },
  ])
    assert.throws(() => parseResource(resource), IdentityServiceError, JSON.stringify(resource));
  for (const application of [
    { clientId: "svc_x", redirectUris: ["https://a.test/cb"] },
    { clientId: "app", redirectUris: [] },
    { clientId: "app", redirectUris: ["https://a.test/cb"], secretHash: "plain" },
    { clientId: "app", redirectUris: ["https://a.test/cb"], applicationType: "other" },
  ])
    assert.throws(() => parseApplication(application), IdentityServiceError, JSON.stringify(application));
});
