import {
  identityId,
  type IdentityDatabaseAdapter,
  type JsonObject,
} from "@nightmoss-identity/identity-core";

export interface OidcPersistenceAdapter {
  upsert(
    id: string,
    payload: Record<string, unknown>,
    expiresIn: number,
  ): Promise<void>;
  find(id: string): Promise<Record<string, unknown> | undefined>;
  findByUserCode(
    userCode: string,
  ): Promise<Record<string, unknown> | undefined>;
  findByUid(uid: string): Promise<Record<string, unknown> | undefined>;
  consume(id: string): Promise<void>;
  destroy(id: string): Promise<void>;
  revokeByGrantId(grantId: string): Promise<void>;
}
export function createOidcAdapterFactory(
  database: IdentityDatabaseAdapter,
  now: () => Date = () => new Date(),
) {
  return (model: string): OidcPersistenceAdapter => {
    const instant = () => now().toISOString();
    const visible = async (
      record: Awaited<ReturnType<typeof database.reads.oauthArtifacts.find>>,
    ) => {
      if (record === null) return undefined;
      // Expiry cleanup is deliberately left to a worker. Deleting after a read could
      // race with an upsert and remove a freshly renewed artifact with the same key.
      if (record.expiresAt !== undefined && record.expiresAt <= instant())
        return undefined;
      return {
        ...record.payload,
        ...(record.consumedAt === undefined
          ? {}
          : { consumed: Math.floor(Date.parse(record.consumedAt) / 1000) }),
      };
    };
    return {
      async upsert(id, payloadValue, expiresIn) {
        if (!Number.isSafeInteger(expiresIn) || expiresIn < 0)
          throw new TypeError("expiresIn must be a non-negative integer");
        const payload = asJson(payloadValue);
        const timestamp = instant();
        const prior = await database.reads.oauthArtifacts.find(model, id);
        await database.transaction((r) =>
          r.oauthArtifacts.upsert({
            model,
            id,
            payload,
            ...(expiresIn === 0
              ? {}
              : {
                  expiresAt: new Date(
                    Date.parse(timestamp) + expiresIn * 1000,
                  ).toISOString(),
                }),
            ...stringField(payloadValue, "grantId"),
            ...stringField(payloadValue, "userCode"),
            ...stringField(payloadValue, "uid"),
            ...accountField(payloadValue),
            createdAt: prior?.createdAt ?? timestamp,
            updatedAt: timestamp,
            version: prior?.version ?? 0,
          }),
        );
      },
      async find(id) {
        return visible(await database.reads.oauthArtifacts.find(model, id));
      },
      async findByUserCode(code) {
        return visible(
          await database.reads.oauthArtifacts.findByUserCode(model, code),
        );
      },
      async findByUid(uid) {
        return visible(
          await database.reads.oauthArtifacts.findByUid(model, uid),
        );
      },
      async consume(id) {
        const consumed = await database.transaction((r) =>
          r.oauthArtifacts.consume(model, id, instant()),
        );
        if (consumed === null)
          throw Object.assign(new Error("invalid_grant"), {
            statusCode: 400, expose: true, error_description: "Credential has already been used or revoked",
          });
      },
      async destroy(id) {
        await database.transaction((r) => r.oauthArtifacts.destroy(model, id));
      },
      async revokeByGrantId(grantId) {
        await database.transaction((r) =>
          r.oauthArtifacts.revokeByGrantId(grantId),
        );
      },
    };
  };
}
function asJson(value: Record<string, unknown>): JsonObject {
  const serialized = JSON.stringify(value);
  if (serialized === undefined)
    throw new TypeError("OIDC payload must be JSON serializable");
  return JSON.parse(serialized) as JsonObject;
}
function accountField(value: Record<string, unknown>) {
  const accountId = value["accountId"];
  if (typeof accountId !== "string") return {};
  try {
    return { accountId: identityId<"user">(accountId) };
  } catch {
    return {};
  }
}
function stringField(
  value: Record<string, unknown>,
  name: "grantId" | "userCode" | "uid",
) {
  const field = value[name];
  return typeof field === "string" ? { [name]: field } : {};
}
