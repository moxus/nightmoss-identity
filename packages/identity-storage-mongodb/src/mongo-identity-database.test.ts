import assert from "node:assert/strict";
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
} else {
  test(
    "MongoDB contract requires IDENTITY_TEST_MONGODB_URI",
    { skip: !process.env.CI },
    () => assert.fail("CI must run the contract against a real MongoDB"),
  );
}
