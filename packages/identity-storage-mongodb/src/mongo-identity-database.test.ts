import assert from "node:assert/strict";
import { connect, createServer, type AddressInfo, type Socket } from "node:net";
import test from "node:test";
import type { IdentityDatabaseAdapter } from "@nightmoss-identity/identity-core";
import { identityDatabaseAdapterContract } from "@nightmoss-identity/identity-core/testing";
import { MongoClient } from "mongodb";
import {
  identityCollectionName,
  MongoIdentityDatabaseAdapter,
} from "./mongo-identity-database.js";

test("uses a dedicated validated collection namespace", () => {
  assert.equal(identityCollectionName("identity_", "users"), "identity_users");
  assert.throws(
    () =>
      new MongoIdentityDatabaseAdapter({
        uri: "mongodb://localhost",
        databaseName: "bad name",
      }),
    TypeError,
  );
});

const uri = process.env.IDENTITY_TEST_MONGODB_URI;
if (uri) {
  const resources = new WeakMap<
    IdentityDatabaseAdapter,
    { client: MongoClient; databaseName: string }
  >();
  identityDatabaseAdapterContract("MongoDB", {
    async create() {
      const client = new MongoClient(uri);
      await client.connect();
      const databaseName = `identity_test_${crypto.randomUUID().replaceAll("-", "_")}`;
      const adapter = new MongoIdentityDatabaseAdapter({
        client,
        databaseName,
      });
      resources.set(adapter, { client, databaseName });
      return adapter;
    },
    async destroy(adapter) {
      const resource = resources.get(adapter);
      if (resource === undefined) return;
      try {
        await resource.client.db(resource.databaseName).dropDatabase();
      } finally {
        await resource.client.close();
      }
    },
  });
  test("a server that stops answering is reported soon", { timeout: 20_000 }, async (t) => {
    const target = new URL(uri);
    const sockets: Socket[] = [];
    let silent = false;
    // Connections stay open but at some point carry no more data.
    const proxy = createServer((client) => {
      const server = connect(Number(target.port || 27_017), target.hostname);
      if (!silent) client.pipe(server).pipe(client);
      for (const socket of [client, server]) {
        socket.on("error", () => undefined);
        sockets.push(socket);
      }
    });
    await new Promise<void>((resolve) => proxy.listen(0, "127.0.0.1", resolve));
    const adapter = new MongoIdentityDatabaseAdapter({
      uri: `mongodb://127.0.0.1:${(proxy.address() as AddressInfo).port}/?directConnection=true`,
      databaseName: `identity_test_${crypto.randomUUID().replaceAll("-", "_")}`,
      socketTimeoutMs: 1_000,
    });
    t.after(async () => {
      for (const socket of sockets) socket.destroy();
      proxy.close();
      await adapter.close();
    });
    await adapter.initialize();
    await adapter.reads.users.list({ limit: 1 });
    silent = true;
    for (const socket of sockets) socket.unpipe();
    const started = Date.now();
    await assert.rejects(adapter.reads.users.list({ limit: 1 }));
    assert.ok(Date.now() - started < 10_000);
  });
} else {
  test(
    "MongoDB contract requires IDENTITY_TEST_MONGODB_URI",
    { skip: !process.env.CI },
    () => assert.fail("CI must run the contract against a real MongoDB"),
  );
}
