import assert from "node:assert/strict";
import test from "node:test";
import { identityId, type UserId } from "@nightmoss-identity/identity-core";
import { InMemoryIdentityDatabaseAdapter } from "@nightmoss-identity/identity-core/testing";
import { createTotpService, totpCode } from "./totp-service.js";
import { IdentityServiceError } from "./errors.js";
import { createIdentityService } from "./identity-service.js";
import { createServiceAccountService } from "./service-account-service.js";
import { createIdentityUserLifecycleService } from "./user-lifecycle-service.js";

const passwordOptions = {
  memoryKiB: 8192,
  passes: 2,
  parallelism: 2,
  tagLength: 16,
  saltLength: 16,
} as const;

async function insertBrowserSession(
  database: InMemoryIdentityDatabaseAdapter,
  userId: UserId,
  id: string,
) {
  const idHash = identityId<"session-hash">(id);
  await database.transaction((repositories) =>
    repositories.browserSessions.insert({
      idHash,
      userId,
      authenticationVersion: 2,
      createdAt: "2026-01-01T00:01:00.000Z",
      lastSeenAt: "2026-01-01T00:01:00.000Z",
      expiresAt: "2026-01-01T08:01:00.000Z",
      version: 0,
    }),
  );
  return idHash;
}

test("runs the complete administrator-controlled user lifecycle without leaking secrets", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  let clock = new Date("2026-01-01T00:00:00.000Z");
  let bootstrapSequence = 0;
  let authenticationRandom = 0;
  const authentication = createIdentityService(database, {
    passwordHashing: passwordOptions,
    now: () => clock,
    randomId: () => `bootstrap_${++bootstrapSequence}`,
    randomBytes: (size) => Buffer.alloc(size, ++authenticationRandom),
  });
  const administrator = await authentication.bootstrapAdministrator({
    login: "admin@example.test",
    displayName: "Administrator",
    password: "Correct-Horse_2026!",
  });
  let lifecycleSequence = 0;
  const lifecycle = createIdentityUserLifecycleService(database, {
    passwordHashing: passwordOptions,
    credentials: {
      setupTtlMs: 60 * 60_000,
      recoveryTtlMs: 30 * 60_000,
      tokenBytes: 32,
    },
    now: () => clock,
    randomId: () => `lifecycle_${++lifecycleSequence}`,
    randomBytes: (size) => Buffer.alloc(size, lifecycleSequence + 2),
  });
  const administratorId = administrator.subject as never;

  const issued = await lifecycle.createPendingUser({
    actorId: administratorId,
    login: "USER@example.test",
    displayName: "User",
  });
  assert.equal(issued.user.status, "pending-setup");
  assert.equal(
    JSON.stringify(
      await lifecycle.getUser(administratorId, issued.user.id),
    ).includes(issued.credential),
    false,
  );
  assert.equal(
    JSON.stringify(
      await lifecycle.listUsers(administratorId, { limit: 10 }),
    ).includes("idHash"),
    false,
  );
  await assert.rejects(
    () =>
      authentication.authenticatePassword({
        login: "user@example.test",
        password: "Initial-Secret_2026!",
      }),
    isCode("invalid_credentials"),
  );
  await assert.rejects(
    () =>
      lifecycle.createPendingUser({
        actorId: issued.user.id,
        login: "forbidden@example.test",
        displayName: "Forbidden",
      }),
    isCode("forbidden"),
  );

  clock = new Date("2026-01-01T00:01:00.000Z");
  const activated = await lifecycle.redeemCredential({
    credential: issued.credential,
    password: "Initial-Secret_2026!",
  });
  assert.equal(activated.status, "active");
  await assert.rejects(
    () =>
      lifecycle.redeemCredential({
        credential: issued.credential,
        password: "Initial-Secret_2026!",
      }),
    isCode("invalid_credential"),
  );
  const browserSession = await insertBrowserSession(database, issued.user.id, "before-recovery");

  const renamed = await lifecycle.updateUser({
    actorId: administratorId,
    userId: issued.user.id,
    expectedVersion: activated.version,
    login: "renamed@example.test",
    displayName: "Renamed User",
  });
  assert.equal(renamed.login, "renamed@example.test");
  await assert.rejects(
    () =>
      lifecycle.updateUser({
        actorId: administratorId,
        userId: issued.user.id,
        expectedVersion: activated.version,
        displayName: "Stale",
      }),
    isCode("conflict"),
  );

  const factors = createTotpService(database, {
    encryptionKey: Buffer.alloc(32, 1), issuerName: "Nightmoss", now: () => clock,
  });
  const enrollment = await factors.beginEnrollment(issued.user.id, renamed.login);
  await factors.confirmEnrollment(issued.user.id, enrollment.enrollment, totpCode(enrollment.secret, Math.floor(clock.getTime() / 30_000)));
  const firstRecovery = await lifecycle.startPasswordRecovery({
    actorId: administratorId,
    userId: issued.user.id,
  });
  const secondRecovery = await lifecycle.startPasswordRecovery({
    actorId: administratorId,
    userId: issued.user.id,
  });
  assert.equal(await factors.isEnrolled(issued.user.id), true);
  assert.notEqual(firstRecovery.credential, secondRecovery.credential);
  assert.ok((await database.reads.browserSessions.findByHash(browserSession))?.revokedAt);
  await assert.rejects(
    () =>
      lifecycle.redeemCredential({
        credential: firstRecovery.credential,
        password: "Recovery-Password_2026!",
      }),
    isCode("invalid_credential"),
  );
  await lifecycle.redeemCredential({
    credential: secondRecovery.credential,
    password: "Recovery-Password_2026!",
  });
  assert.equal(await factors.isEnrolled(issued.user.id), false);
  await authentication.authenticatePassword({
    login: "renamed@example.test",
    password: "Recovery-Password_2026!",
  });

  const changedSession = await insertBrowserSession(database, issued.user.id, "before-change");
  await lifecycle.changePassword({
    userId: issued.user.id,
    currentPassword: "Recovery-Password_2026!",
    newPassword: "Changed-Password_2026!",
  });
  assert.ok((await database.reads.browserSessions.findByHash(changedSession))?.revokedAt);

  await lifecycle.assignAdministrator({
    actorId: administratorId,
    userId: issued.user.id,
  });
  await lifecycle.disableUser({
    actorId: administratorId,
    userId: issued.user.id,
  });
  await assert.rejects(
    () =>
      authentication.authenticatePassword({
        login: "renamed@example.test",
        password: "Changed-Password_2026!",
      }),
    isCode("invalid_credentials"),
  );
  await lifecycle.reenableUser({
    actorId: administratorId,
    userId: issued.user.id,
  });
  await lifecycle.revokeAdministrator({
    actorId: administratorId,
    userId: issued.user.id,
  });
  await assert.rejects(
    () =>
      lifecycle.disableUser({
        actorId: administratorId,
        userId: administratorId,
      }),
    (error: unknown) =>
      error instanceof IdentityServiceError &&
      error.code === "conflict" &&
      error.message.includes("final active"),
  );

  const audits = await database.reads.audit.list({ limit: 200 });
  const serializedAudit = JSON.stringify(audits);
  assert.equal(serializedAudit.includes(issued.credential), false);
  assert.equal(serializedAudit.includes(firstRecovery.credential), false);
  assert.ok(
    audits.items.some(
      (event) => event.type === "identity.administrator.assigned",
    ),
  );
  assert.ok(
    audits.items.some(
      (event) => event.type === "identity.administrator.revoked",
    ),
  );
  await database.close();
});

test("allows only one concurrent setup redemption", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  let sequence = 0;
  const options = {
    passwordHashing: passwordOptions,
    now: () => new Date("2026-01-01T00:00:00.000Z"),
    randomId: () => `race_${++sequence}`,
    randomBytes: (size: number) => Buffer.alloc(size, sequence + 1),
  };
  const authentication = createIdentityService(database, options);
  const administrator = await authentication.bootstrapAdministrator({
    login: "admin@example.test",
    displayName: "Administrator",
    password: "Correct-Horse_2026!",
  });
  const lifecycle = createIdentityUserLifecycleService(database, options);
  const issued = await lifecycle.createPendingUser({
    actorId: administrator.subject as never,
    login: "race@example.test",
    displayName: "Race",
  });
  const results = await Promise.allSettled([
    lifecycle.redeemCredential({
      credential: issued.credential,
      password: "Winner-Password_2026!",
    }),
    lifecycle.redeemCredential({
      credential: issued.credential,
      password: "Winner-Password_2026!",
    }),
  ]);
  assert.equal(
    results.filter((result) => result.status === "fulfilled").length,
    1,
  );
  assert.equal(
    results.filter((result) => result.status === "rejected").length,
    1,
  );
  await database.close();
});

test("replaces the setup credential of a person with pending setup only", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  let clock = new Date("2026-01-01T00:00:00.000Z");
  const options = { passwordHashing: passwordOptions, now: () => clock };
  const authentication = createIdentityService(database, options);
  const administrator = await authentication.bootstrapAdministrator({
    login: "admin@example.test",
    displayName: "Administrator",
    password: "Correct-Horse_2026!",
  });
  const actorId = administrator.subject as never;
  const lifecycle = createIdentityUserLifecycleService(database, options);
  const login = "late@example.test";
  const password = "Initial-Secret_2026!";
  const first = await lifecycle.createPendingUser({ actorId, login, displayName: "Late" });
  const userId = first.user.id;
  const refused = (credential: string) =>
    assert.rejects(
      () => lifecycle.redeemCredential({ credential, password }),
      isCode("invalid_credential"),
    );

  clock = new Date(Date.parse(first.expiresAt) + 1);
  await refused(first.credential);
  const second = await lifecycle.reissueSetupCredential({ actorId, userId });
  assert.equal(second.purpose, "setup");
  assert.equal(second.user.status, "pending-setup");
  assert.ok(Date.parse(second.expiresAt) > clock.getTime());

  // A credential that has not expired ends too.
  const third = await lifecycle.reissueSetupCredential({ actorId, userId });
  await refused(second.credential);
  const redeemed = await lifecycle.redeemCredential({ credential: third.credential, password });
  assert.equal(redeemed.status, "active");
  assert.equal((await authentication.authenticatePassword({ login, password })).subject, userId);

  const { items } = await lifecycle.listAuditEvents(actorId, { limit: 50 });
  const issued = items.filter(({ type }) => type === "identity.credential.issued");
  assert.equal(issued.length, 3);
  assert.ok(issued.every((event) => event.actorId === actorId && event.subjectId === userId));
  assert.ok(!JSON.stringify(items).includes(third.credential));

  const reissue = (actor: never) => () =>
    lifecycle.reissueSetupCredential({ actorId: actor, userId });
  await assert.rejects(reissue(actorId), isCode("conflict"));
  await assert.rejects(reissue(userId as never), isCode("forbidden"));
  await lifecycle.disableUser({ actorId, userId });
  await assert.rejects(reissue(actorId), isCode("conflict"));
  await database.close();
});

test("recovers a person whose account was disabled before setup was completed", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  const options = { passwordHashing: passwordOptions };
  const authentication = createIdentityService(database, options);
  const administrator = await authentication.bootstrapAdministrator({
    login: "admin@example.test",
    displayName: "Administrator",
    password: "Correct-Horse_2026!",
  });
  const actorId = administrator.subject as never;
  const lifecycle = createIdentityUserLifecycleService(database, options);
  const issued = await lifecycle.createPendingUser({
    actorId,
    login: "late@example.test",
    displayName: "Late",
  });
  const userId = issued.user.id;
  await lifecycle.disableUser({ actorId, userId });
  await lifecycle.reenableUser({ actorId, userId });
  const password = "Initial-Secret_2026!";
  await assert.rejects(
    () => lifecycle.redeemCredential({ credential: issued.credential, password }),
    isCode("invalid_credential"),
  );

  const recovery = await lifecycle.startPasswordRecovery({ actorId, userId });
  const redeemed = await lifecycle.redeemCredential({
    credential: recovery.credential,
    password,
  });
  assert.equal(redeemed.status, "active");
  assert.equal(
    (await authentication.authenticatePassword({ login: "late@example.test", password })).subject,
    userId,
  );

  // A later recovery replaces that password like any other.
  const again = await lifecycle.startPasswordRecovery({ actorId, userId });
  await assert.rejects(
    () => authentication.authenticatePassword({ login: "late@example.test", password }),
    isCode("invalid_credentials"),
  );
  await lifecycle.redeemCredential({
    credential: again.credential,
    password: "Second-Secret_2026!",
  });
  await database.close();
});

test("never issues a recovery credential for a service account", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  const options = { passwordHashing: passwordOptions };
  const administrator = await createIdentityService(database, options).bootstrapAdministrator({
    login: "admin@example.test",
    displayName: "Administrator",
    password: "Correct-Horse_2026!",
  });
  const actorId = administrator.subject as never;
  const created = await createServiceAccountService(database, {
    resources: { api: { resource: "https://api.example.test/", scopes: ["read"] } },
  }).createServiceAccount({
    actorId,
    displayName: "Backup job",
  });
  await assert.rejects(
    () =>
      createIdentityUserLifecycleService(database, options).startPasswordRecovery({
        actorId,
        userId: created.id,
      }),
    isCode("conflict"),
  );
  await database.close();
});

function isCode(code: IdentityServiceError["code"]) {
  return (error: unknown) =>
    error instanceof IdentityServiceError && error.code === code;
}
