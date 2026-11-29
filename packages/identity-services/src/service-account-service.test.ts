import assert from "node:assert/strict";
import test from "node:test";
import { InMemoryIdentityDatabaseAdapter } from "@nightmoss-identity/identity-core/testing";

import { createIdentityService } from "./identity-service.js";
import {
  createServiceAccountService,
  storedClientSecret,
} from "./service-account-service.js";
import { createIdentityUserLifecycleService } from "./user-lifecycle-service.js";

test("human administrators create, rotate and revoke confidential service clients", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  let authenticationSequence = 0;
  const authentication = createIdentityService(database, {
    passwordHashing: {
      memoryKiB: 8192,
      passes: 2,
      parallelism: 2,
      tagLength: 16,
      saltLength: 16,
    },
    randomId: () => `administrator_${++authenticationSequence}`,
    randomBytes: (size) => Buffer.alloc(size, 7),
  });
  const administrator = await authentication.bootstrapAdministrator({
    login: "admin@example.test",
    displayName: "Administrator",
    password: "Correct-Horse_2026!",
  });
  let sequence = 0;
  let secretByte = 10;
  const service = createServiceAccountService(database, {
    resources: {
      mcp: {
        resource: "https://app.example/mcp",
        scopes: ["app:read", "app:write"],
      },
    },
    randomId: () => `service_${++sequence}`,
    randomBytes: (size) => Buffer.alloc(size, ++secretByte),
  });

  const account = await service.createServiceAccount({
    actorId: administrator.subject as never,
    displayName: "Build automation",
  });
  assert.equal(account.kind, "service");
  assert.equal(account.status, "active");
  const lifecycle = createIdentityUserLifecycleService(database, {
    passwordHashing: {
      memoryKiB: 8192,
      passes: 2,
      parallelism: 2,
      tagLength: 16,
      saltLength: 16,
    },
  });
  await assert.rejects(
    lifecycle.startPasswordRecovery({
      actorId: administrator.subject as never,
      userId: account.id,
    }),
    { code: "conflict" },
  );

  const issued = await service.createClient({
    actorId: administrator.subject as never,
    serviceAccountId: account.id,
    clientName: "Build automation client",
    resource: "mcp",
    scopes: ["app:read"],
  });
  assert.equal(issued.serviceAccountId, account.id);
  assert.ok(issued.clientSecret.length >= 64);
  const stored = await database.reads.oauthArtifacts.find(
    "Client",
    issued.clientId,
  );
  assert.equal(stored?.accountId, account.id);
  assert.equal(stored?.payload.service_account_id, account.id);
  // Only a digest of the secret is persisted.
  assert.equal(JSON.stringify(stored).includes(issued.clientSecret), false);
  assert.equal(
    stored?.payload.client_secret,
    storedClientSecret(issued.clientSecret),
  );
  // A secret written in the clear by an earlier version is replaced once.
  assert.ok(stored);
  await database.transaction((repositories) =>
    repositories.oauthArtifacts.upsert({
      ...stored,
      payload: { ...stored.payload, client_secret: issued.clientSecret },
    }),
  );
  assert.equal(await service.hashStoredClientSecrets(), 1);
  assert.equal(await service.hashStoredClientSecrets(), 0);
  const migrated = await database.reads.oauthArtifacts.find(
    "Client",
    issued.clientId,
  );
  assert.equal(
    migrated?.payload.client_secret,
    storedClientSecret(issued.clientSecret),
  );
  assert.equal(migrated?.accountId, account.id);
  const listed = await service.listClients({
    actorId: administrator.subject as never,
    serviceAccountId: account.id,
    page: { limit: 10 },
  });
  assert.deepEqual(listed.items.map((client) => client.clientId), [
    issued.clientId,
  ]);
  assert.equal(JSON.stringify(listed).includes(issued.clientSecret), false);

  const rotated = await service.rotateClientSecret({
    actorId: administrator.subject as never,
    clientId: issued.clientId,
  });
  assert.notEqual(rotated.clientSecret, issued.clientSecret);
  assert.equal(
    (await database.reads.oauthArtifacts.find("Client", issued.clientId))
      ?.payload.client_secret,
    storedClientSecret(rotated.clientSecret),
  );

  await service.revokeClient({
    actorId: administrator.subject as never,
    clientId: issued.clientId,
  });
  assert.equal(
    await database.reads.oauthArtifacts.find("Client", issued.clientId),
    null,
  );
  assert.equal(await service.isClientRevoked(issued.clientId), true);
  assert.equal(await service.isClientRevoked("human-client"), false);
  const audit = await database.reads.audit.list({ limit: 20 });
  assert.equal(JSON.stringify(audit).includes(issued.clientSecret), false);
  assert.equal(JSON.stringify(audit).includes(rotated.clientSecret), false);
});
