import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { FastifyInstance, FastifyReply } from "fastify";

// Both the development build and the production image ship this directory.
const defaultDirectory = fileURLToPath(new URL("./web/", import.meta.url));
const assetTypes: Record<string, string> = {
  css: "text/css; charset=utf-8",
  js: "application/javascript; charset=utf-8",
};

export function registerAdminAssets(
  app: FastifyInstance,
  basePath: string,
  directory = defaultDirectory,
): void {
  const prefix = basePath + "/admin";
  const headers = (reply: FastifyReply) =>
    reply
      .header("x-content-type-options", "nosniff")
      .header("referrer-policy", "no-referrer")
      .header("x-frame-options", "DENY")
      .header("content-security-policy", [
        "default-src 'none'", "script-src 'self'", "style-src 'self'",
        "img-src 'self' data:", "connect-src 'self'", "font-src 'self'",
        "base-uri 'self'", "frame-ancestors 'none'", "form-action 'self'",
      ].join("; "));

  app.get(prefix, (_request, reply) => reply.redirect(prefix + "/"));
  app.get(prefix + "/", async (_request, reply) => {
    const index = await readFile(join(directory, "index.html"), "utf8");
    return headers(reply).type("text/html").header("cache-control", "no-store").send(index);
  });
  app.get<{ Params: { file: string } }>(prefix + "/assets/:file", async (request, reply) => {
    const { file } = request.params;
    // Vite emits flat, content-hashed names. Only its public JS and CSS belong here.
    const match = /^[-\w.]+\.(css|js)$/u.exec(file);
    const mime = match && assetTypes[match[1]!];
    if (!mime) return reply.callNotFound();
    try {
      const body = await readFile(join(directory, "assets", file));
      return headers(reply).type(mime).header("cache-control", "public, max-age=31536000, immutable").send(body);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return reply.callNotFound();
      throw error;
    }
  });
}
