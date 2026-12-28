/**
 * Prepares a throwaway instance for a security scan: creates the administrator,
 * signs in like the CLI and the console do, and prints request headers per role.
 */
import assert from "node:assert/strict";
import { loadConfig } from "../src/config.js";
import { ADMIN, administratorToken, BOOTSTRAP_TOKEN, REGISTRY, type Harness } from "./support.js";

const baseUrl = process.env.SCAN_BASE_URL;
assert.ok(baseUrl, "SCAN_BASE_URL is required");

interface Request {
  readonly method: string;
  readonly url: string;
  readonly headers?: Record<string, string>;
  readonly payload?: string | object;
}
const send = async ({ method, url, headers = {}, payload }: Request) => {
  const response = await fetch(baseUrl + url, {
    method,
    redirect: "manual",
    headers: { ...headers, ...(typeof payload === "object" ? { "content-type": "application/json" } : {}) },
    ...(payload === undefined ? {} : { body: typeof payload === "object" ? JSON.stringify(payload) : payload }),
  });
  const body = await response.text();
  return {
    statusCode: response.status,
    body,
    json: () => JSON.parse(body) as unknown,
    headers: { ...Object.fromEntries(response.headers), "set-cookie": response.headers.getSetCookie() },
  };
};

const created = await send({
  method: "POST", url: "/v1/bootstrap",
  headers: { "x-identity-bootstrap-token": BOOTSTRAP_TOKEN }, payload: ADMIN,
});
assert.equal(created.statusCode, 201);

// The test helpers only need `inject`, which goes over the network here.
const harness = { app: { inject: send }, base: "", config: loadConfig() } as unknown as Harness;
const authorization = `Bearer ${await administratorToken(harness)}`;
for (const [path, records] of [["/v1/resources", REGISTRY.resources], ["/v1/applications", REGISTRY.clients]] as const)
  for (const payload of records)
    assert.equal((await send({ method: "POST", url: path, headers: { authorization }, payload })).statusCode, 201);
// A second person, so that the scan has someone other than itself to change.
assert.equal((await send({
  method: "POST", url: "/v1/users", headers: { authorization },
  payload: { login: "person@example.test", displayName: "Pat Person" },
})).statusCode, 201);

console.log(JSON.stringify({ roles: { administrator: { headers: { Authorization: authorization } } } }));
