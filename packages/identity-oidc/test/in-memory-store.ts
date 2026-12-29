import type { AdapterPayload } from "oidc-provider";
import type { OidcArtifactStore } from "../src/index.js";

/** Small deterministic store for protocol tests. */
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
