import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { IdentityDatabaseAdapter } from "../storage.js";
import {
  IdentityConflictError,
  IdentityAlreadyExistsError,
  IdentityStorageError,
} from "../errors.js";
import {
  identityId,
  type BrowserSession,
  type IdentityAdministratorAssignment,
  type IdentityUser,
  type OAuthArtifact,
  type PasswordCredential,
  type SetupRecoveryCredential,
} from "../types.js";

export interface IdentityAdapterContractFixture {
  create(): IdentityDatabaseAdapter | Promise<IdentityDatabaseAdapter>;
  destroy?(adapter: IdentityDatabaseAdapter): Promise<void>;
}

export function identityDatabaseAdapterContract(
  name: string,
  fixture: IdentityAdapterContractFixture,
): void {
  describe(`${name} identity adapter contract`, { concurrency: false }, () => {
    const withAdapter = async (
      work: (adapter: IdentityDatabaseAdapter) => Promise<void>,
    ) => {
      const adapter = await fixture.create();
      await adapter.initialize();
      try {
        await work(adapter);
      } finally {
        await adapter.close();
        await fixture.destroy?.(adapter);
      }
    };
    const user = (): IdentityUser => ({
      id: identityId("usr_contract"),
      normalizedLogin: "user@example.test",
      displayName: "User",
      status: "active",
      kind: "human",
      authenticationVersion: 1,
      createdAt: "2026-01-01T00:00:00.000Z",
      updatedAt: "2026-01-01T00:00:00.000Z",
      version: 0,
    });

    it("commits and rolls back atomically", () =>
      withAdapter(async (adapter) => {
        const value = user();
        await adapter.transaction((r) => r.users.insert(value));
        await assert.rejects(
          adapter.transaction(async (r) => {
            await r.administratorAssignments.insert({
              scope: "global",
              role: "identity-administrator",
              userId: value.id,
              status: "active",
              assignedAt: value.createdAt,
              version: 0,
            });
            await r.audit.append({
              id: identityId("aud_rollback"),
              type: "test",
              occurredAt: value.createdAt,
              data: {},
            });
            throw new Error("rollback");
          }),
        );
        assert.equal(
          (await adapter.reads.audit.list({ limit: 10 })).items.length,
          0,
        );
        assert.equal(
          await adapter.reads.administratorAssignments.findByUserId(value.id),
          null,
        );
      }));

    it("paginates audit records in occurrence order", () =>
      withAdapter(async (adapter) => {
        await adapter.transaction(async (r) => {
          await r.audit.append({
            id: identityId("aud_second"),
            type: "second",
            occurredAt: "2026-01-01T00:00:02.000Z",
            data: {},
          });
          await r.audit.append({
            id: identityId("aud_first"),
            type: "first",
            occurredAt: "2026-01-01T00:00:01.000Z",
            data: {},
          });
        });
        const first = await adapter.reads.audit.list({ limit: 1 });
        assert.equal(first.items[0]?.type, "first");
        assert.ok(first.nextCursor);
        const second = await adapter.reads.audit.list({
          limit: 1,
          after: first.nextCursor,
        });
        assert.equal(second.items[0]?.type, "second");
        assert.equal(second.nextCursor, undefined);
      }));

    it("seeks backward through audit records using occurrence time and ID", () =>
      withAdapter(async (adapter) => {
        await adapter.transaction(async (r) => {
          for (const [suffix, occurredAt] of [
            ["new_a", "2026-01-01T00:00:02.000Z"],
            ["old", "2026-01-01T00:00:01.000Z"],
            ["new_b", "2026-01-01T00:00:02.000Z"],
          ] as const) {
            await r.audit.append({
              id: identityId(`aud_${suffix}`),
              type: suffix,
              occurredAt,
              data: {},
            });
          }
        });
        const first = await adapter.reads.audit.list({ limit: 1, order: "desc" });
        assert.deepEqual(first.items.map(({ type }) => type), ["new_b"]);
        assert.ok(first.nextCursor);
        await adapter.transaction((r) => r.audit.append({
          id: identityId("aud_later"),
          type: "later",
          occurredAt: "2026-01-01T00:00:03.000Z",
          data: {},
        }));
        const second = await adapter.reads.audit.list({
          limit: 2,
          order: "desc",
          after: first.nextCursor,
        });
        assert.deepEqual(second.items.map(({ type }) => type), ["new_a", "old"]);
        assert.equal(second.nextCursor, undefined);
      }));

    it("rejects cursors it did not issue", () =>
      withAdapter(async (adapter) => {
        const encode = (value: string) => Buffer.from(value).toString("base64url");
        for (const after of ["0", encode("null"), encode("[]"), encode('{"at":1,"id":"x"}'), encode('{"at":"x"}')])
          for (const list of [
            () => adapter.reads.users.list({ limit: 1, after }),
            () => adapter.reads.audit.list({ limit: 1, after }),
            () => adapter.reads.setupCredentials.listByUser(user().id, { limit: 1, after }),
            () => adapter.reads.oauthArtifacts.listByModel("Client", { limit: 1, after }),
          ])
            await assert.rejects(
              async () => list(),
              (error) => error instanceof IdentityStorageError && error.code === "invalid_cursor",
            );
      }));

    it("reports a login that is already taken when a user changes", () =>
      withAdapter(async (adapter) => {
        const value = user();
        const other: IdentityUser = {
          ...value,
          id: identityId("usr_other"),
          normalizedLogin: "other@example.test",
        };
        await adapter.transaction((r) => r.users.insert(value));
        await adapter.transaction((r) => r.users.insert(other));
        await assert.rejects(
          adapter.transaction((r) =>
            r.users.compareAndSet(
              { ...other, normalizedLogin: value.normalizedLogin, version: 1 },
              0,
            ),
          ),
          IdentityAlreadyExistsError,
        );
      }));

    it("enforces user uniqueness and optimistic updates", () =>
      withAdapter(async (adapter) => {
        const value = user();
        await adapter.transaction((r) => r.users.insert(value));
        await assert.rejects(
          adapter.transaction((r) =>
            r.users.insert({ ...value, id: identityId("usr_other") }),
          ),
          IdentityAlreadyExistsError,
        );
        await adapter.transaction((r) =>
          r.users.compareAndSet(
            { ...value, displayName: "Changed", version: 1 },
            0,
          ),
        );
        await assert.rejects(
          adapter.transaction((r) =>
            r.users.compareAndSet({ ...value, version: 1 }, 0),
          ),
          IdentityConflictError,
        );
        assert.equal(
          (await adapter.reads.users.list({ limit: 10 })).items[0]?.displayName,
          "Changed",
        );
      }));

    it("persists one explicit bootstrap administrator with optimistic revocation", () =>
      withAdapter(async (adapter) => {
        const assignment: IdentityAdministratorAssignment = {
          scope: "global",
          role: "identity-administrator",
          userId: user().id,
          status: "active",
          assignedAt: user().createdAt,
          version: 0,
        };
        await adapter.transaction((r) =>
          r.administratorAssignments.insert(assignment),
        );
        await assert.rejects(
          adapter.transaction((r) =>
            r.administratorAssignments.insert({
              ...assignment,
              userId: identityId("usr_second_bootstrap"),
            }),
          ),
          IdentityAlreadyExistsError,
        );
        const revoked: IdentityAdministratorAssignment = {
          ...assignment,
          status: "revoked",
          revokedAt: "2026-01-01T00:01:00.000Z",
          revokedBy: identityId("usr_revoker"),
          version: 1,
        };
        await adapter.transaction((r) =>
          r.administratorAssignments.compareAndSet(revoked, 0),
        );
        await assert.rejects(
          adapter.transaction((r) =>
            r.administratorAssignments.compareAndSet(revoked, 0),
          ),
          IdentityConflictError,
        );
        assert.deepEqual(
          await adapter.reads.administratorAssignments.findByUserId(
            assignment.userId,
          ),
          revoked,
        );
      }));

    it("consumes live setup credentials once and rejects expired credentials", () =>
      withAdapter(async (adapter) => {
        const credential = (
          id: string,
          expiresAt: string,
        ): SetupRecoveryCredential => ({
          idHash: identityId(id),
          userId: user().id,
          purpose: "setup",
          createdAt: user().createdAt,
          createdBy: identityId("usr_creator"),
          expiresAt,
          version: 0,
        });
        const live = credential(
          "stc_live_contract",
          "2026-01-02T00:00:00.000Z",
        );
        const expired = credential(
          "stc_expired_contract",
          "2026-01-01T00:00:01.000Z",
        );
        await adapter.transaction(async (r) => {
          await r.setupCredentials.insert(live);
          await r.setupCredentials.insert(expired);
        });
        const consumed = await adapter.transaction((r) =>
          r.setupCredentials.consume(
            live.idHash,
            "2026-01-01T00:01:00.000Z",
          ),
        );
        assert.equal(consumed?.version, 1);
        assert.equal(
          await adapter.transaction((r) =>
            r.setupCredentials.consume(
              live.idHash,
              "2026-01-01T00:02:00.000Z",
            ),
          ),
          null,
        );
        assert.equal(
          await adapter.transaction((r) =>
            r.setupCredentials.consume(
              expired.idHash,
              "2026-01-01T00:02:00.000Z",
            ),
          ),
          null,
        );
        assert.equal(
          (
            await adapter.reads.setupCredentials.listByUser(user().id, {
              limit: 10,
            })
          ).items.length,
          2,
        );
      }));

    it("persists credentials and revocable opaque sessions", () =>
      withAdapter(async (adapter) => {
        const value = user();
        const credential: PasswordCredential = {
          userId: value.id,
          algorithm: "argon2id",
          parameters: {
            memoryKiB: 8192,
            passes: 2,
            parallelism: 2,
            tagLength: 16,
          },
          salt: "salt",
          hash: "hash",
          changedAt: value.createdAt,
          version: 0,
        };
        const session: BrowserSession = {
          idHash: identityId("ses_hash_contract"),
          userId: value.id,
          authenticationVersion: 1,
          createdAt: value.createdAt,
          lastSeenAt: value.createdAt,
          expiresAt: "2026-01-02T00:00:00.000Z",
          version: 0,
        };
        await adapter.transaction(async (r) => {
          await r.users.insert(value);
          await r.passwordCredentials.insert(credential);
          await r.browserSessions.insert(session);
        });
        assert.deepEqual(
          await adapter.reads.passwordCredentials.findByUserId(value.id),
          credential,
        );
        assert.equal(
          await adapter.transaction((r) =>
            r.browserSessions.revokeAllForUser(
              value.id,
              "2026-01-01T01:00:00.000Z",
            ),
          ),
          1,
        );
        assert.ok(
          (await adapter.reads.browserSessions.findByHash(session.idHash))
            ?.revokedAt,
        );
      }));

    it("supports oidc-provider artifact lifecycle and secondary lookups", () =>
      withAdapter(async (adapter) => {
        const artifact: OAuthArtifact = {
          model: "AuthorizationCode",
          id: "code-1",
          payload: { accountId: "usr_contract" },
          accountId: user().id,
          grantId: "grant-1",
          userCode: "USER-CODE",
          uid: "interaction-1",
          createdAt: "2026-01-01T00:00:00.000Z",
          updatedAt: "2026-01-01T00:00:00.000Z",
          version: 0,
        };
        await adapter.transaction((r) => r.oauthArtifacts.upsert(artifact));
        assert.equal(
          (
            await adapter.reads.oauthArtifacts.findByUserCode(
              artifact.model,
              "USER-CODE",
            )
          )?.id,
          artifact.id,
        );
        assert.equal(
          (
            await adapter.reads.oauthArtifacts.findByUid(
              artifact.model,
              "interaction-1",
            )
          )?.id,
          artifact.id,
        );
        const consume = () => adapter.transaction((r) =>
          r.oauthArtifacts.consume(artifact.model, artifact.id, "2026-01-01T00:01:00.000Z"),
        );
        const consumers = await Promise.all([consume(), consume()]);
        assert.equal(consumers.filter((record) => record?.consumedAt).length, 1);
        assert.equal(consumers.filter((record) => record === null).length, 1);
        await adapter.transaction((r) =>
          r.oauthArtifacts.upsert({
            ...artifact,
            id: "code-2",
            userCode: "OTHER",
            uid: "other",
          }),
        );
        const firstPage =
          await adapter.reads.oauthArtifacts.listByAccount(
            user().id,
            artifact.model,
            { limit: 1 },
          );
        assert.equal(firstPage.items.length, 1);
        assert.ok(firstPage.nextCursor);
        assert.equal(
          (
            await adapter.reads.oauthArtifacts.listByAccount(
              user().id,
              artifact.model,
              { limit: 1, after: firstPage.nextCursor },
            )
          ).items.length,
          1,
        );
        assert.equal(
          (
            await adapter.reads.oauthArtifacts.listByAccount(
              user().id,
              "Client",
              { limit: 10 },
            )
          ).items.length,
          0,
        );
        assert.equal(
          await adapter.transaction((r) =>
            r.oauthArtifacts.revokeByGrantId("grant-1"),
          ),
          2,
        );
        assert.equal(
          await adapter.reads.oauthArtifacts.find(artifact.model, artifact.id),
          null,
        );
        await adapter.transaction((r) =>
          r.oauthArtifacts.upsert({ ...artifact, grantId: "grant-2" }),
        );
        assert.equal(
          await adapter.transaction((r) =>
            r.oauthArtifacts.destroy(artifact.model, artifact.id),
          ),
          true,
        );
        await adapter.transaction((r) =>
          r.oauthArtifacts.upsert({
            ...artifact,
            id: "account-owned",
            grantId: "account-grant",
            userCode: "ACCOUNT-CODE",
            uid: "account-interaction",
          }),
        );
        assert.equal(
          await adapter.transaction((r) =>
            r.oauthArtifacts.revokeForAccount(user().id),
          ),
          1,
        );

        for (const [id, expiresAt] of [
          ["expired", "2026-01-01T00:00:00.000Z"],
          ["current", "2026-03-01T00:00:00.000Z"],
          ["unbounded", undefined],
        ] as const) {
          await adapter.transaction((r) =>
            r.oauthArtifacts.upsert({
              model: "RefreshToken",
              id,
              payload: {},
              ...(expiresAt === undefined ? {} : { expiresAt }),
              createdAt: "2025-12-01T00:00:00.000Z",
              updatedAt: "2025-12-01T00:00:00.000Z",
              version: 0,
            }),
          );
        }
        assert.equal(
          await adapter.transaction((r) =>
            r.oauthArtifacts.deleteExpired("2026-02-01T00:00:00.000Z"),
          ),
          1,
        );
        assert.equal(
          await adapter.reads.oauthArtifacts.find("RefreshToken", "expired"),
          null,
        );
        for (const id of ["current", "unbounded"])
          assert.notEqual(
            await adapter.reads.oauthArtifacts.find("RefreshToken", id),
            null,
          );
      }));
  });
}
