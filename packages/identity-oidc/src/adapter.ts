import { errors } from "oidc-provider";
import type { Adapter, AdapterFactory, AdapterPayload } from "oidc-provider";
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

/** Small deterministic implementation for protocol tests and embedding. */
export class InMemoryOidcArtifactStore implements OidcArtifactStore {
  readonly #values = new Map<
    string,
    {
      readonly payload: AdapterPayload;
      readonly expiresAt?: Date;
    }
  >();

  #key(model: string, id: string): string {
    return `${model}\0${id}`;
  }

  async upsert(
    value: Parameters<OidcArtifactStore["upsert"]>[0],
  ): Promise<void> {
    this.#values.set(this.#key(value.model, value.id), {
      payload: structuredClone(value.payload),
      ...(value.expiresAt === undefined
        ? {}
        : { expiresAt: new Date(value.expiresAt) }),
    });
  }

  async update(
    value: Parameters<OidcArtifactStore["update"]>[0],
  ): Promise<boolean> {
    if (!this.#values.has(this.#key(value.model, value.id))) return false;
    await this.upsert(value);
    return true;
  }

  async find(model: string, id: string) {
    const value = this.#values.get(this.#key(model, id));
    if (value === undefined) return null;
    return {
      model,
      id,
      payload: structuredClone(value.payload),
      ...(value.expiresAt === undefined
        ? {}
        : { expiresAt: new Date(value.expiresAt) }),
    };
  }

  async findByUserCode(model: string, userCode: string) {
    return this.#findWhere(model, (payload) => payload.userCode === userCode);
  }

  async findByUid(model: string, uid: string) {
    return this.#findWhere(model, (payload) => payload.uid === uid);
  }

  async consume(model: string, id: string, consumedAt: Date): Promise<boolean> {
    const key = this.#key(model, id);
    const current = this.#values.get(key);
    if (current === undefined || current.payload.consumed !== undefined) return false;
    this.#values.set(key, {
      ...current,
      payload: {
        ...current.payload,
        consumed: Math.floor(consumedAt.getTime() / 1_000),
      },
    });
    return true;
  }

  async destroy(model: string, id: string): Promise<void> {
    this.#values.delete(this.#key(model, id));
  }

  async revokeByGrantId(model: string, grantId: string): Promise<void> {
    for (const [key, value] of this.#values) {
      if (key.startsWith(`${model}\0`) && value.payload.grantId === grantId) {
        this.#values.delete(key);
      }
    }
  }

  #findWhere(model: string, predicate: (payload: AdapterPayload) => boolean) {
    for (const [key, value] of this.#values) {
      if (!key.startsWith(`${model}\0`) || !predicate(value.payload)) continue;
      const id = key.slice(model.length + 1);
      return Promise.resolve({
        model,
        id,
        payload: structuredClone(value.payload),
        ...(value.expiresAt === undefined
          ? {}
          : { expiresAt: new Date(value.expiresAt) }),
      });
    }
    return Promise.resolve(null);
  }
}
