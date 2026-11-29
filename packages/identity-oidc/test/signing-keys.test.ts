import assert from "node:assert/strict";
import { test } from "node:test";

import {
  SigningKeyRotationError,
  SigningKeyRotationService,
  type SigningKeyRing,
  type SigningKeyStore,
} from "../src/index.js";

class MemoryStore implements SigningKeyStore {
  public value: SigningKeyRing | null = null;

  public async load(): Promise<SigningKeyRing | null> {
    return this.value === null ? null : structuredClone(this.value);
  }

  public async compareAndSet(
    value: SigningKeyRing,
    expectedVersion: number | null,
  ): Promise<void> {
    if ((this.value?.version ?? null) !== expectedVersion)
      throw new SigningKeyRotationError("conflict", "stale key ring");
    this.value = structuredClone(value);
  }
}

test("stages, activates and retires signing keys without a verification gap", async () => {
  const store = new MemoryStore();
  let now = new Date("2026-01-01T00:00:00.000Z");
  const service = new SigningKeyRotationService(store, {
    minimumStagingMs: 1_000,
    verificationOverlapMs: 10_000,
    now: () => now,
  });

  const initial = await service.initialize();
  const oldKid = initial.keys[0]!.kid;
  const staged = await service.stage();
  const newKid = staged.keys.find(({ status }) => status === "staged")!.kid;
  assert.deepEqual(
    (await service.providerJwks()).keys.map(({ kid }) => kid),
    [oldKid, newKid],
  );

  await assert.rejects(
    service.activate(newKid),
    (error: unknown) =>
      error instanceof SigningKeyRotationError &&
      error.code === "staging_incomplete",
  );
  now = new Date(now.getTime() + 1_000);
  const activated = await service.activate(newKid);
  assert.equal(
    activated.keys.find(({ kid }) => kid === oldKid)?.status,
    "retiring",
  );
  assert.deepEqual(
    (await service.providerJwks()).keys.map(({ kid }) => kid),
    [newKid, oldKid],
  );

  await assert.rejects(
    service.retire(oldKid),
    (error: unknown) =>
      error instanceof SigningKeyRotationError &&
      error.code === "verification_incomplete",
  );
  now = new Date(now.getTime() + 10_000);
  const retired = await service.retire(oldKid);
  const persisted = await store.load();
  assert.deepEqual(persisted?.rotationAudit?.map(({ version, action, kid, actor }) => [version, action, kid, actor]), [
    [1, "stage", newKid, "host-operator"], [2, "activate", newKid, "host-operator"], [3, "retire", oldKid, "host-operator"],
  ]);
  assert.deepEqual(retired.keys.map(({ kid }) => kid), [newKid]);
});

test("rejects stale writes and invalid signing transitions", async () => {
  const store = new MemoryStore();
  const service = new SigningKeyRotationService(store, {
    minimumStagingMs: 0,
    verificationOverlapMs: 1,
  });
  const initial = await service.initialize();
  await assert.rejects(service.activate(initial.keys[0]!.kid), {
    code: "invalid_transition",
  });
  await service.stage();
  await assert.rejects(service.stage(), { code: "invalid_transition" });
});
