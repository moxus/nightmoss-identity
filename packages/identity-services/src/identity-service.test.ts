import assert from "node:assert/strict";
import test from "node:test";
import { InMemoryIdentityDatabaseAdapter } from "@nightmoss-identity/identity-core/testing";
import { IdentityServiceError } from "./errors.js";
import { createIdentityService } from "./identity-service.js";
import { createOidcAdapterFactory } from "./oidc-adapter.js";

test("bootstraps one user and its global administrator assignment atomically", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  let sequence = 0;
  const service = createIdentityService(database, {
    passwordHashing: {
      memoryKiB: 8192,
      passes: 2,
      parallelism: 2,
      tagLength: 16,
      saltLength: 16,
    },
    now: () => new Date("2026-01-01T00:00:00.000Z"),
    randomId: () => `bootstrap_${++sequence}`,
    randomBytes: (size) => Buffer.alloc(size, 7),
  });
  const principal = await service.bootstrapAdministrator({
    login: "admin@example.test",
    displayName: "Administrator",
    password: "Correct-Horse_2026!",
  });
  const user = await database.reads.users.findById(principal.subject as never);
  assert.ok(user);
  assert.deepEqual(
    await database.reads.administratorAssignments.findByUserId(user.id),
    {
      scope: "global",
      role: "identity-administrator",
      userId: user.id,
      status: "active",
      assignedAt: user.createdAt,
      version: 0,
    },
  );
  await assert.rejects(
    () =>
      service.bootstrapAdministrator({
        login: "other@example.test",
        displayName: "Other",
        password: "Different-Horse_2026!",
      }),
    (error: unknown) =>
      error instanceof IdentityServiceError &&
      error.code === "bootstrap_unavailable",
  );
  assert.equal((await database.reads.users.list({ limit: 10 })).items.length, 1);
  assert.deepEqual(
    (await database.reads.audit.list({ limit: 10 })).items.map(
      (event) => event.type,
    ),
    ["identity.user.created", "identity.administrator.assigned"],
  );
  await database.close();
});

test("authenticates bootstrapped users with Argon2id and opaque revocable sessions", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  let sequence = 0;
  let clock = new Date("2026-01-01T00:00:00.000Z");
  const service = createIdentityService(database, {
    passwordHashing: {
      memoryKiB: 8192,
      passes: 2,
      parallelism: 2,
      tagLength: 16,
      saltLength: 16,
    },
    now: () => clock,
    randomId: () => `identity_${++sequence}`,
    randomBytes: (size) => Buffer.alloc(size, sequence + 1),
  });
  const created = await service.bootstrapAdministrator({
    login: "ADMIN@example.test",
    displayName: "Administrator",
    password: "Correct-Horse_2026!",
  });
  const user = await database.reads.users.findById(created.subject as never);
  assert.equal(user?.normalizedLogin, "admin@example.test");
  const credential =
    user === null
      ? null
      : await database.reads.passwordCredentials.findByUserId(user.id);
  assert.equal(credential?.algorithm, "argon2id");
  assert.notEqual(credential?.hash, "Correct-Horse_2026!");
  assert.equal(
    (
      await service.authenticatePassword({
        login: "admin@example.test",
        password: "Correct-Horse_2026!",
      })
    ).subject,
    created.subject,
  );
  assert.equal(
    (await service.findAccountById(created.subject))?.subject,
    created.subject,
  );
  assert.equal(await service.findAccountById("not a valid identity id"), null);
  assert.deepEqual(
    (await database.reads.audit.list({ limit: 10 })).items.map(
      (event) => event.type,
    ),
    ["identity.user.created", "identity.administrator.assigned"],
  );
  const session = await service.login({
    login: "admin@example.test",
    password: "Correct-Horse_2026!",
  });
  assert.equal(
    (await service.authenticate(session.token)).subject,
    created.subject,
  );
  assert.equal(
    await database.reads.browserSessions.findByHash(session.token as never),
    null,
  );
  await service.logout(session.token);
  await assert.rejects(
    () => service.authenticate(session.token),
    (error: unknown) =>
      error instanceof IdentityServiceError && error.code === "invalid_session",
  );
  assert.deepEqual(
    (await database.reads.audit.list({ limit: 10 })).items.map(
      (event) => event.type,
    ),
    [
      "identity.user.created",
      "identity.administrator.assigned",
      "identity.session.created",
      "identity.session.revoked",
    ],
  );
  clock = new Date("2026-01-01T01:00:00.000Z");
  await assert.rejects(
    () =>
      service.login({
        login: "missing@example.test",
        password: "Wrong-Password_2026!",
      }),
    (error: unknown) =>
      error instanceof IdentityServiceError &&
      error.code === "invalid_credentials",
  );
  await database.close();
});

test("provides oidc-provider compatible general artifact persistence", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  let now = new Date("2026-01-01T00:00:00.000Z");
  const adapter = createOidcAdapterFactory(
    database,
    () => now,
  )("AuthorizationCode");
  await adapter.upsert(
    "code-1",
    {
      accountId: "usr_1",
      grantId: "grant-1",
      userCode: "ABCD",
      uid: "interaction",
    },
    60,
  );
  assert.equal((await adapter.find("code-1"))?.accountId, "usr_1");
  assert.equal((await adapter.findByUserCode("ABCD"))?.accountId, "usr_1");
  assert.equal((await adapter.findByUid("interaction"))?.accountId, "usr_1");
  now = new Date("2026-01-01T00:00:10.000Z");
  await adapter.consume("code-1");
  await assert.rejects(adapter.consume("code-1"), { message: "invalid_grant", statusCode: 400, expose: true });
  assert.equal((await adapter.find("code-1"))?.consumed, 1_767_225_610);
  await adapter.revokeByGrantId("grant-1");
  assert.equal(await adapter.find("code-1"), undefined);
  await adapter.upsert("expired", { accountId: "usr_1" }, 1);
  now = new Date("2026-01-01T00:01:00.000Z");
  assert.equal(await adapter.find("expired"), undefined);
  await database.close();
});
