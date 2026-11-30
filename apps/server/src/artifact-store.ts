import {
  identityId,
  type IdentityDatabaseAdapter,
  type JsonObject,
} from "@nightmoss-identity/identity-core";
import type { OidcArtifactStore } from "@nightmoss-identity/identity-oidc";

const jsonObject = (value: unknown): JsonObject => {
  const serialized = JSON.stringify(value);
  if (serialized === undefined)
    throw new TypeError("OIDC artifact must be JSON serializable");
  return JSON.parse(serialized) as JsonObject;
};

/** Persists oidc-provider artifacts in the Identity database. */
export const artifactStore = (
  database: IdentityDatabaseAdapter,
): OidcArtifactStore => ({
  async upsert(value) {
    const now = new Date().toISOString();
    const prior = await database.reads.oauthArtifacts.find(
      value.model,
      value.id,
    );
    const payload = jsonObject(value.payload);
    await database.transaction(async (repositories) => {
      await repositories.oauthArtifacts.upsert({
        model: value.model,
        id: value.id,
        payload,
        ...(value.expiresAt === undefined
          ? {}
          : { expiresAt: value.expiresAt.toISOString() }),
        ...(typeof value.payload.grantId === "string"
          ? { grantId: value.payload.grantId }
          : {}),
        ...(typeof value.payload.userCode === "string"
          ? { userCode: value.payload.userCode }
          : {}),
        ...(typeof value.payload.uid === "string"
          ? { uid: value.payload.uid }
          : {}),
        ...(typeof value.payload.accountId === "string"
          ? {
              accountId: identityId<"user">(value.payload.accountId),
            }
          : {}),
        createdAt: prior?.createdAt ?? now,
        updatedAt: now,
        version: prior?.version ?? 0,
      });
    });
  },

  async find(model, id) {
    const value = await database.reads.oauthArtifacts.find(model, id);
    return value === null
      ? null
      : {
          model,
          id,
          payload: {
            ...value.payload,
            ...(value.consumedAt === undefined
              ? {}
              : { consumed: Math.floor(Date.parse(value.consumedAt) / 1_000) }),
          },
          ...(value.expiresAt === undefined
            ? {}
            : { expiresAt: new Date(value.expiresAt) }),
        };
  },

  async findByUserCode(model, userCode) {
    const value = await database.reads.oauthArtifacts.findByUserCode(
      model,
      userCode,
    );
    return value === null
      ? null
      : {
          model,
          id: value.id,
          payload: value.payload,
          ...(value.expiresAt === undefined
            ? {}
            : { expiresAt: new Date(value.expiresAt) }),
        };
  },

  async findByUid(model, uid) {
    const value = await database.reads.oauthArtifacts.findByUid(model, uid);
    return value === null
      ? null
      : {
          model,
          id: value.id,
          payload: value.payload,
          ...(value.expiresAt === undefined
            ? {}
            : { expiresAt: new Date(value.expiresAt) }),
        };
  },

  async consume(model, id, consumedAt) {
    return database.transaction(async (repositories) => {
      const consumed = await repositories.oauthArtifacts.consume(
        model,
        id,
        consumedAt.toISOString(),
      );
      return consumed !== null;
    });
  },

  async destroy(model, id) {
    await database.transaction(async (repositories) => {
      await repositories.oauthArtifacts.destroy(model, id);
    });
  },

  async revokeByGrantId(_model, grantId) {
    await database.transaction(async (repositories) => {
      await repositories.oauthArtifacts.revokeByGrantId(grantId);
    });
  },

  async deleteExpired(before) {
    return database.transaction((repositories) =>
      repositories.oauthArtifacts.deleteExpired(before.toISOString()),
    );
  },
});

