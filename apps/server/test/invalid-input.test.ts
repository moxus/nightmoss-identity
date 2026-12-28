import assert from "node:assert/strict";
import test from "node:test";
import { administratorToken, bootstrap, start } from "./support.js";

test("malformed identifiers and cursors are client errors", async (t) => {
  const h = await start(t);
  await bootstrap(h);
  const headers = { authorization: `Bearer ${await administratorToken(h)}` };
  const send = (method: "GET" | "POST" | "PUT" | "DELETE", url: string, payload?: object) =>
    h.app.inject({ method, url: `${h.base}/v1${url}`, headers, ...(payload === undefined ? {} : { payload }) });

  const resource = await send("POST", "/resources", {
    name: "notes", resource: "https://notes.example.test", scopes: ["notes:read"],
  });
  assert.equal(resource.statusCode, 201, resource.body);
  const account = await send("POST", "/service-accounts", { displayName: "Worker" });
  assert.equal(account.statusCode, 201, account.body);
  const accountId = /svc_[\w-]+/u.exec(account.body)?.[0];
  assert.ok(accountId);

  for (const [method, url] of [
    ["GET", "/users/a.b/resource-access"],
    ["PUT", "/resources/notes/access/a.b"],
    ["DELETE", "/resources/notes/access/a.b"],
  ] as const) {
    const response = await send(method, url);
    assert.equal(response.statusCode, 404, `${method} ${url}: ${response.body}`);
    assert.equal(response.json().code, "not_found");
  }
  for (const url of ["/users", "/audit", `/service-accounts/${accountId}/clients`]) {
    const response = await send("GET", `${url}?after=0`);
    assert.equal(response.statusCode, 400, `${url}: ${response.body}`);
    assert.equal(response.json().code, "invalid_cursor");
  }
});

test("the audit log stays readable after a short resource name", async (t) => {
  const h = await start(t);
  await bootstrap(h);
  const headers = { authorization: `Bearer ${await administratorToken(h)}` };
  const created = await h.app.inject({
    method: "POST", url: `${h.base}/v1/resources`, headers,
    payload: { name: "a", resource: "https://a.example.test", scopes: ["a:read"] },
  });
  assert.equal(created.statusCode, 201, created.body);
  const audit = await h.app.inject({ url: `${h.base}/v1/audit`, headers });
  assert.equal(audit.statusCode, 200, audit.body);
  assert.ok(audit.json().items.some((event: { subjectId?: string }) => event.subjectId === "a"));
});
