import assert from "node:assert/strict";
import test from "node:test";
import { identityId } from "@nightmoss-identity/identity-core";
import { InMemoryIdentityDatabaseAdapter } from "@nightmoss-identity/identity-core/testing";
import { createTotpService, totpCode } from "./totp-service.js";

test("matches the RFC 6238 SHA-1 reference values", () => {
  // Secret "12345678901234567890" in base32; six-digit truncation of the
  // RFC 6238 appendix B values.
  const secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
  assert.equal(totpCode(secret, Math.floor(59 / 30)), "287082");
  assert.equal(totpCode(secret, Math.floor(1111111109 / 30)), "081804");
  assert.equal(totpCode(secret, Math.floor(1234567890 / 30)), "005924");
});

test("enrols, verifies without replay and consumes recovery codes", async () => {
  const database = new InMemoryIdentityDatabaseAdapter();
  await database.initialize();
  let time = Date.parse("2026-11-29T12:00:00.000Z");
  const service = createTotpService(database, {
    encryptionKey: Buffer.alloc(32, 9),
    issuerName: "Nightmoss",
    now: () => new Date(time),
  });
  const user = identityId<"user">("usr_totp");
  await database.transaction(r => r.users.insert({
    id: user, normalizedLogin: "admin@example.test", displayName: "Admin", kind: "human", status: "active",
    authenticationVersion: 1, createdAt: new Date(time).toISOString(), updatedAt: new Date(time).toISOString(), version: 0,
  }));
  const counter = () => Math.floor(time / 1_000 / 30);

  assert.equal(await service.isEnrolled(user), false);
  const previous = await service.beginEnrollment(user, "admin@example.test");
  await database.transaction(async r => {
    const current = await r.users.findById(user);
    assert.ok(current);
    await r.users.compareAndSet({ ...current, authenticationVersion: 2, version: 1 }, 0);
  });
  assert.equal(await service.confirmEnrollment(user, previous.enrollment, totpCode(previous.secret, counter())), null);
  await assert.rejects(service.resumeEnrollment(user, "admin@example.test", previous.enrollment));
  const enrollment = await service.beginEnrollment(user, "admin@example.test");
  assert.notEqual(enrollment.secret, previous.secret);
  assert.match(enrollment.uri, /^otpauth:\/\/totp\/Nightmoss%3Aadmin%40example\.test\?secret=/u);
  // Resuming shows the same secret; another start never does.
  assert.deepEqual(
    await service.resumeEnrollment(user, "admin@example.test", enrollment.enrollment),
    enrollment,
  );
  const other = await service.beginEnrollment(user, "admin@example.test");
  assert.notEqual(other.secret, enrollment.secret);
  assert.equal(enrollment.enrollment.includes(enrollment.secret), false);
  assert.equal(
    await service.confirmEnrollment(user, enrollment.enrollment, totpCode(other.secret, counter())),
    null,
  );
  assert.equal(await service.confirmEnrollment(user, "forged", totpCode(other.secret, counter())), null);
  // A pending enrolment is not yet a login requirement.
  assert.equal(await service.isEnrolled(user), false);
  assert.equal(await service.verify(user, totpCode(enrollment.secret, counter())), false);

  assert.equal(await database.reads.oauthArtifacts.find("TotpCredential", user), null);

  assert.equal(await service.confirmEnrollment(user, enrollment.enrollment, "000000"), null);
  const codes = await service.confirmEnrollment(
    user,
    enrollment.enrollment,
    totpCode(enrollment.secret, counter()),
  );
  assert.equal(codes?.length, 10);
  assert.equal(
    JSON.stringify(
      await database.reads.oauthArtifacts.find("TotpCredential", user),
    ).includes(enrollment.secret),
    false,
  );
  // A setup that was open elsewhere cannot replace the enrolled one.
  assert.equal(
    await service.confirmEnrollment(user, other.enrollment, totpCode(other.secret, counter())),
    null,
  );
  assert.equal(await service.isEnrolled(user), true);
  assert.equal(
    JSON.stringify(
      await database.reads.oauthArtifacts.find("TotpCredential", user),
    ).includes((codes?.[0] ?? "").replace("-", "")),
    false,
  );

  // The code that confirmed the enrolment cannot be used again.
  assert.equal(await service.verify(user, totpCode(enrollment.secret, counter())), false);
  time += 30_000;
  const next = totpCode(enrollment.secret, counter());
  assert.equal(await service.verify(user, next), true);
  assert.equal(await service.verify(user, next), false);
  // One step of drift is tolerated, older codes are not.
  time += 60_000;
  assert.equal(await service.verify(user, totpCode(enrollment.secret, counter() - 1)), true);
  time += 120_000;
  assert.equal(await service.verify(user, totpCode(enrollment.secret, counter() - 3)), false);

  const recovery = codes?.[3] ?? "";
  assert.equal(await service.verify(user, recovery.toLowerCase()), true);
  assert.equal(await service.verify(user, recovery), false);
  assert.equal(await service.verify(user, "AAAAA-AAAAA"), false);

  await assert.rejects(service.beginEnrollment(user, "admin@example.test"));
  await service.reset(user);
  assert.equal(await service.isEnrolled(user), false);
});
