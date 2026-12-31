import assert from "node:assert/strict";
import { hkdfSync, randomBytes } from "node:crypto";
import { readFile, stat, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { loadIdentityMaterial } from "../src/material.js";
import { FileSigningKeyStore } from "../src/signing-key-store.js";
import { temporaryDirectory } from "./support.js";

test("upgrading preserves the TOTP key across subsequent CSRF rotations", async (t) => {
  const keysDirectory = await temporaryDirectory(t);
  const input = { keysDirectory, signingKeyStagingSeconds: 300, signingKeyVerificationSeconds: 3600 };
  const secretsPath = join(keysDirectory, "secrets.json");
  const randomKey = () => randomBytes(48).toString("base64url");
  const legacy = { cookieKeys: [randomKey(), randomKey()], csrfKey: randomKey() };
  await writeFile(secretsPath, JSON.stringify(legacy), { mode: 0o600 });
  const expected = Buffer.from(hkdfSync("sha256", legacy.csrfKey, Buffer.alloc(0), "nightmoss-totp-secret-v1", 32));
  const upgraded = await loadIdentityMaterial(input);
  assert.deepEqual(upgraded.totpEncryptionKey, expected);
  assert.equal((await stat(join(keysDirectory, "totp-key.json"))).mode & 0o777, 0o600);
  await writeFile(secretsPath, JSON.stringify({ ...legacy, csrfKey: randomKey() }));
  assert.deepEqual((await loadIdentityMaterial(input)).totpEncryptionKey, expected);
  assert.equal((await readFile(secretsPath, "utf8")).includes(legacy.csrfKey), false);
});

test("a lock left by an interrupted key change names the file to delete", async (t) => {
  const keysDirectory = await temporaryDirectory(t);
  await loadIdentityMaterial({ keysDirectory, signingKeyStagingSeconds: 300, signingKeyVerificationSeconds: 3600 });
  const path = join(keysDirectory, "signing-key-ring.json");
  const store = new FileSigningKeyStore(path);
  const ring = await store.load();
  assert.ok(ring);
  await writeFile(`${path}.lock`, "");
  await assert.rejects(store.compareAndSet(ring, ring.version), (error: Error) => {
    assert.ok(error.message.includes(`delete ${path}.lock`), error.message);
    return true;
  });
});
