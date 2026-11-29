import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import Fastify from "fastify";
import { registerAdminAssets } from "../src/admin-assets.js";

test("serves the console under the issuer path and limits file access to compiled assets", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "identity-web-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  await mkdir(join(directory, "assets"));
  await writeFile(join(directory, "index.html"), "<title>Identity</title>");
  await writeFile(join(directory, "assets/app-a1.js"), "export {}");
  const app = Fastify();
  t.after(() => app.close());
  registerAdminAssets(app, "/issuer", directory);
  assert.equal((await app.inject("/issuer/admin")).headers.location, "/issuer/admin/");
  const page = await app.inject("/issuer/admin/");
  assert.equal(page.statusCode, 200);
  assert.match(page.body, /Identity/);
  assert.equal(page.headers["cache-control"], "no-store");
  const asset = await app.inject("/issuer/admin/assets/app-a1.js");
  assert.equal(asset.statusCode, 200);
  assert.match(String(asset.headers["content-type"]), /javascript/);
  for (const path of ["assets/missing.css", "assets/private.json", "assets/..%2Fapp.js", "debug"]) {
    assert.equal((await app.inject("/issuer/admin/" + path)).statusCode, 404);
  }
});
