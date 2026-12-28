const FAILURE_WINDOW_MS = 15 * 60 * 1_000;
const FAILURE_ENTRIES = 10_000;

/**
 * Counts failures per key inside a fixed window that starts with the first
 * failure. Once the limit is reached the key stays blocked until the window
 * ends. Memory is bounded; state is per process.
 */
export const failureWindow = (limit: number, now: () => number = Date.now) => {
  const entries = new Map<string, { count: number; until: number }>();
  const live = (key: string) => {
    const entry = entries.get(key);
    if (entry === undefined) return undefined;
    if (entry.until > now()) return entry;
    entries.delete(key);
    return undefined;
  };
  return {
    blocked: (key: string): boolean => (live(key)?.count ?? 0) >= limit,
    fail(key: string): void {
      const entry = live(key);
      entries.delete(key);
      entries.set(key, {
        count: (entry?.count ?? 0) + 1,
        until: entry?.until ?? now() + FAILURE_WINDOW_MS,
      });
      while (entries.size > FAILURE_ENTRIES) {
        const oldest = entries.keys().next().value;
        if (oldest === undefined) break;
        entries.delete(oldest);
      }
    },
    /** Takes back one failure that was counted before its outcome was known. */
    forgive(key: string): void {
      const entry = live(key);
      if (entry !== undefined) entry.count = Math.max(0, entry.count - 1);
    },
    clear: (key: string): void => void entries.delete(key),
  };
};
