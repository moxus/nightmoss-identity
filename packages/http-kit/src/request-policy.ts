import type { FastifyInstance, FastifyRequest } from "fastify";
import { ApiHttpError, installErrorHandler } from "./errors.js";

/** A bounded process-local fixed window shared by routes on one listener. */
export class RequestQuota {
  private readonly counts = new Map<string, number>();
  private window = -1;

  constructor(
    private readonly limit = 600,
    private readonly capacity = 10_000,
    private readonly now = Date.now,
  ) {}

  consume(key: string): void {
    const window = Math.floor(this.now() / 60_000);
    if (window !== this.window) {
      this.window = window;
      this.counts.clear();
    }
    const count = this.counts.get(key) ?? 0;
    if (count >= this.limit || (count === 0 && this.counts.size >= this.capacity))
      throw new ApiHttpError("rate_limited", "Request limit exceeded", 429);
    this.counts.set(key, count + 1);
  }
}

declare module "fastify" {
  interface FastifyInstance {
    principalQuota?: RequestQuota;
  }
}

export function consumePrincipalQuota(request: FastifyRequest, subject: string): void {
  request.server.principalQuota?.consume(subject);
}

export function installHttpRequestPolicy(
  app: FastifyInstance,
  allowedManagementOrigins?: ReadonlySet<string>,
): void {
  if (app.hasDecorator("principalQuota")) return;
  app.decorate("principalQuota", new RequestQuota());
  installErrorHandler(app);
  app.addHook("onRequest", async (request, reply) => {
    reply.header("x-request-id", request.id).header("x-trace-id", request.id);
    const origin = request.headers.origin;
    const route = request.routeOptions.url ?? "";
    if (origin !== undefined && allowedManagementOrigins !== undefined
      && !["GET", "HEAD", "OPTIONS"].includes(request.method)
      && (route.includes("/v1/") || route.endsWith("/setup"))
      && !allowedManagementOrigins.has(origin))
      throw new ApiHttpError("forbidden", "Origin is not permitted", 403);
    if (request.raw.rawHeaders.length > 128 * 2)
      throw new ApiHttpError("headers_too_large", "Too many headers", 431);
    const queryStart = request.url.indexOf("?");
    if (queryStart < 0) return;
    const query = request.url.slice(queryStart + 1);
    if (Buffer.byteLength(query) > 8192 || query.split("&", 65).length > 64)
      throw new ApiHttpError("bad_request", "Query exceeds request limits", 400);
  });
}
