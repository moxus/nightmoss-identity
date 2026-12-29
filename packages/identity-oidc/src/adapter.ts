import { errors } from "oidc-provider";
import type { Adapter, AdapterFactory } from "oidc-provider";
import type { OidcArtifactStore } from "./types.js";

const live = (expiresAt: Date | undefined): boolean =>
  expiresAt === undefined || expiresAt.getTime() > Date.now();

export const createOidcAdapterFactory =
  (store: OidcArtifactStore): AdapterFactory =>
  (model: string): Adapter => ({
    async upsert(id, payload, expiresIn) {
      await store.upsert({
        model,
        id,
        payload,
        expiresAt: new Date(Date.now() + expiresIn * 1_000),
      });
    },

    async find(id) {
      const found = await store.find(model, id);
      if (found === null || !live(found.expiresAt)) return undefined;
      return found.payload;
    },

    async findByUserCode(userCode) {
      const found = await store.findByUserCode(model, userCode);
      if (found === null || !live(found.expiresAt)) return undefined;
      return found.payload;
    },

    async findByUid(uid) {
      const found = await store.findByUid(model, uid);
      if (found === null || !live(found.expiresAt)) return undefined;
      return found.payload;
    },

    async consume(id) {
      if (await store.consume(model, id, new Date()) === false)
        throw new errors.InvalidGrant("Credential has already been used or revoked");
    },

    async destroy(id) {
      await store.destroy(model, id);
    },

    async revokeByGrantId(grantId) {
      await store.revokeByGrantId(model, grantId);
    },
  });
