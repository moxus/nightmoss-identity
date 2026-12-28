import assert from "node:assert/strict";
import test from "node:test";
import { committed, managementRoutes, render, unusedSupplements } from "./openapi.js";

test("docs/openapi.json matches the registered management routes", async () => {
  const routes = await managementRoutes();
  assert.deepEqual(unusedSupplements(routes), []);
  assert.equal(await committed(), render(routes), "Run `pnpm openapi` and commit docs/openapi.json");
});
