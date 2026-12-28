interface SessionEntry {
  /** Account and client that opened the session. */
  readonly owner: string;
  readonly account: string;
  readonly usedAt: number;
}

/**
 * Remembers which account and client opened an MCP session, so that a session
 * ID is useless to anyone else. Kept in memory: after a restart clients get
 * 404 and initialize again, as the MCP specification asks them to.
 */
export class SessionOwners {
  readonly #entries = new Map<string, SessionEntry>();

  public constructor(
    private readonly idleMs: number,
    private readonly perAccount: number,
    private readonly maximum: number,
    private readonly now: () => number,
  ) {}

  /**
   * Registers a session. An account at its limit loses its own least recently
   * used session, never someone else's; when the table is full, new sessions
   * are refused.
   */
  public claim(session: string, owner: string, account: string): boolean {
    const existing = this.#live(session);
    if (existing !== undefined) return this.use(session, owner);
    this.#dropIdle();
    const own = [...this.#entries].filter(
      ([, entry]) => entry.account === account,
    );
    const oldest = own[0];
    if (oldest !== undefined && own.length >= this.perAccount)
      this.#entries.delete(oldest[0]);
    if (this.#entries.size >= this.maximum) return false;
    this.#touch(session, owner, account);
    return true;
  }

  public use(session: string, owner: string): boolean {
    const entry = this.#live(session);
    if (entry?.owner !== owner) return false;
    this.#touch(session, owner, entry.account);
    return true;
  }

  public forget(session: string): void {
    this.#entries.delete(session);
  }

  // Re-inserting keeps the map ordered from least to most recently used.
  #touch(session: string, owner: string, account: string): void {
    this.#entries.delete(session);
    this.#entries.set(session, { owner, account, usedAt: this.now() });
  }

  #dropIdle(): void {
    for (const [session, entry] of this.#entries) {
      if (this.now() - entry.usedAt <= this.idleMs) return;
      this.#entries.delete(session);
    }
  }

  #live(session: string): SessionEntry | undefined {
    const entry = this.#entries.get(session);
    if (entry === undefined) return undefined;
    if (this.now() - entry.usedAt <= this.idleMs) return entry;
    this.#entries.delete(session);
    return undefined;
  }
}

/** Limits requests per minute and requests in flight for each key. */
export class RequestLimiter {
  #windowStart = 0;
  readonly #counts = new Map<string, number>();
  readonly #active = new Map<string, number>();

  public constructor(
    private readonly perMinute: number,
    private readonly concurrent: number,
    private readonly now: () => number,
  ) {}

  /** Returns a release function, or undefined when the owner is over a limit. */
  public enter(owner: string): (() => void) | undefined {
    if (this.now() - this.#windowStart >= 60_000) {
      this.#windowStart = this.now();
      this.#counts.clear();
    }
    const count = this.#counts.get(owner) ?? 0;
    const active = this.#active.get(owner) ?? 0;
    if (count >= this.perMinute || active >= this.concurrent) return undefined;
    this.#counts.set(owner, count + 1);
    this.#active.set(owner, active + 1);
    let released = false;
    return () => {
      if (released) return;
      released = true;
      const remaining = (this.#active.get(owner) ?? 1) - 1;
      if (remaining > 0) this.#active.set(owner, remaining);
      else this.#active.delete(owner);
    };
  }
}
