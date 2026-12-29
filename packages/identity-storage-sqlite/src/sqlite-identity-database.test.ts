import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { IdentityAlreadyExistsError } from "@nightmoss-identity/identity-core";
import { identityDatabaseAdapterContract } from "@nightmoss-identity/identity-core/testing";
import { SqliteIdentityDatabaseAdapter } from "./sqlite-identity-database.js";
identityDatabaseAdapterContract("native SQLite", {
  async create() {
    const root = await mkdtemp(join(tmpdir(), "identity-sqlite-"));
    const adapter = new SqliteIdentityDatabaseAdapter(
      join(root, "identity", "data.sqlite"),
    );
    (adapter as unknown as { root: string }).root = root;
    return adapter;
  },
  async destroy(adapter) {
    await rm((adapter as unknown as { root: string }).root, {
      recursive: true,
      force: true,
    });
  },
});

test("migrates the v1 Identity schema without replacing the database", async () => {
  const root = await mkdtemp(join(tmpdir(), "identity-sqlite-v1-"));
  const file = join(root, "identity", "data.sqlite");
  const directory = join(root, "identity");
  await mkdir(directory, { recursive: true });
  const old = new DatabaseSync(file);
  old.exec(`
    CREATE TABLE oauth_artifacts(
      model TEXT NOT NULL,id TEXT NOT NULL,json TEXT NOT NULL,
      expires_at TEXT,consumed_at TEXT,grant_id TEXT,user_code TEXT,uid TEXT,
      created_at TEXT NOT NULL,updated_at TEXT NOT NULL,version INTEGER NOT NULL,
      PRIMARY KEY(model,id)
    );
    PRAGMA user_version=1;
  `);
  old.close();
  const adapter = new SqliteIdentityDatabaseAdapter(file);
  try {
    await adapter.initialize();
    assert.deepEqual(
      await adapter.reads.administratorAssignments.list({ limit: 10 }),
      { items: [] },
    );
    await adapter.close();
    const migrated = new DatabaseSync(file);
    assert.equal(migrated.prepare("PRAGMA user_version").get()?.user_version, 2);
    assert.ok(
      migrated
        .prepare(
          "SELECT name FROM sqlite_master WHERE type='table' AND name='setup_credentials'",
        )
        .get(),
    );
    migrated.close();
  } finally {
    await adapter.close();
    await rm(root, { recursive: true, force: true });
  }
});

test("only a duplicate key counts as an existing record", async () => {
  const root = await mkdtemp(join(tmpdir(), "identity-sqlite-errors-"));
  const adapter = new SqliteIdentityDatabaseAdapter(join(root, "data.sqlite"));
  const artifact = {
    model: "Client", id: "one", payload: {}, uid: "uid",
    createdAt: "2026-01-01T00:00:00.000Z", updatedAt: "2026-01-01T00:00:00.000Z", version: 0,
  };
  try {
    await adapter.initialize();
    const other = new TypeError("Names must be unique");
    await assert.rejects(
      adapter.transaction(async () => { throw other; }),
      (error: unknown) => error === other,
    );
    await adapter.reads.oauthArtifacts.insert(artifact);
    // The primary key, then a unique index.
    await assert.rejects(adapter.reads.oauthArtifacts.insert(artifact), IdentityAlreadyExistsError);
    await assert.rejects(adapter.reads.oauthArtifacts.insert({ ...artifact, id: "two" }), IdentityAlreadyExistsError);
  } finally {
    await adapter.close();
    await rm(root, { recursive: true, force: true });
  }
});
