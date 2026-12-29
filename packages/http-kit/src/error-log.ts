/**
 * What may be logged about an unexpected error. Messages and extra properties
 * can quote user input or stored records (a database names the duplicate login),
 * so only the type, a code and the stack frames are kept.
 */
export function errorLogFields(error: unknown): {
  readonly err: { readonly type: string; readonly code?: string | number; readonly stack: string };
} {
  if (!(error instanceof Error)) return { err: { type: typeof error, stack: "" } };
  const { code } = error as { code?: unknown };
  // The message may span lines, so it is cut off before frames are selected.
  const start = error.message === "" ? 0 : (error.stack ?? "").indexOf(error.message) + error.message.length;
  const frames = (error.stack ?? "").slice(start).split("\n")
    .filter((line) => /^\s+at .+(?::\d+:\d+\)?|\(<anonymous>\))$/u.test(line));
  return {
    err: {
      type: error.name,
      ...(typeof code === "number" || (typeof code === "string" && /^\w{1,64}$/u.test(code)) ? { code } : {}),
      stack: [error.name, ...frames].join("\n"),
    },
  };
}
