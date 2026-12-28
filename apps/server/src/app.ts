import { createHash, timingSafeEqual } from "node:crypto";
import { registerIdentityManagementApi } from "@nightmoss-identity/identity-api";
import { IdentityServiceError } from "@nightmoss-identity/identity-services";
import { createAccessTokenValidator } from "@nightmoss-identity/token-validation";
import { createLocalJWKSet } from "jose";
import Fastify, { type FastifyInstance, type RouteOptions } from "fastify";
import { createAdminSessions } from "./admin-session.js";
import {
  MANAGEMENT_AUDIENCE,
  MANAGEMENT_CLIENT_IDS,
  type IdentityServerConfig,
} from "./config.js";
import { createLiveAccountAccessTokenValidator } from "./directory.js";
import { registerAdminAssets } from "./admin-assets.js";
import { initializeIdentity, type Identity } from "./identity.js";

const bootstrapTokenMatches = (candidate: string, expectedHash: string) => {
  if (candidate.length === 0 || Buffer.byteLength(candidate, "utf8") > 1_024)
    return false;
  const actual = createHash("sha256").update(candidate).digest();
  const expected = Buffer.from(expectedHash, "base64url");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
};

export interface IdentityServer {
  readonly app: FastifyInstance;
  readonly identity: Identity;
  close(): Promise<void>;
}

export interface BuildOptions {
  /** Fastify logger setting; tests turn it off. */
  readonly logger?: boolean;
  /** Replaces the outbound fetch for client metadata documents in tests. */
  readonly fetch?: typeof globalThis.fetch;
  /** Observes every registered route; used to generate the API description. */
  readonly onRoute?: (route: RouteOptions) => void;
}

export const buildServer = async (
  config: IdentityServerConfig,
  options: BuildOptions = {},
): Promise<IdentityServer> => {
  const issuer = new URL(config.issuer);
  const basePath = issuer.pathname.replace(/\/$/u, "");
  const app: FastifyInstance = Fastify({
    trustProxy:
      config.http.trustedProxies.length === 0
        ? false
        : [...config.http.trustedProxies],
    bodyLimit: 64 * 1_024,
    ...(options.logger === false
      ? {}
      : {
          logger: {
            level: "info",
            serializers: {
              // Query strings can carry OAuth state; log the path only.
              req: (request: { method: string; url: string; ip: string }) => ({
                method: request.method,
                path: request.url.split("?", 1)[0],
                remoteAddress: request.ip,
              }),
            },
          },
        }),
  });
  const { onRoute } = options;
  if (onRoute !== undefined) app.addHook("onRoute", (route) => onRoute(route));
  const identity = await initializeIdentity(
    config,
    (event) => app.log.info({ audit: event }, event.event),
    (message, error) =>
      app.log.warn(
        { error: error instanceof Error ? error.message : String(error) },
        message,
      ),
    options.fetch,
  );
  try {
    await identity.oidc.registerHttp(app);
    registerAdminAssets(app, basePath);

    const accessTokens = createLiveAccountAccessTokenValidator(
      createAccessTokenValidator({
        issuer: config.issuer,
        audiences: [MANAGEMENT_AUDIENCE],
        algorithms: ["RS256"],
        // Verified against the keys in this process: the server never has
        // to reach its own public address.
        keyResolver: createLocalJWKSet({
          keys: identity.verificationKeys.keys.map((key) => ({ ...key })),
        }),
      }),
      identity.service,
    );
    const adminSessions = createAdminSessions(
      issuer,
      basePath,
      identity,
      accessTokens,
    );

    await registerIdentityManagementApi(app, {
      basePath,
      users: identity.lifecycle,
      registry: identity.registry,
      serviceAccounts: identity.serviceAccounts,
      accessTokens,
      allowedClientIds: MANAGEMENT_CLIENT_IDS,
      authorizeBrowserRequest: adminSessions.authorizeRequest,
    });

    adminSessions.registerHttp(app);

    // Creates the first administrator. Only available while a bootstrap token
    // is configured and no administrator exists yet.
    app.post(`${basePath}/v1/bootstrap`, async (request, reply) => {
      reply.header("cache-control", "no-store");
      const expected = config.bootstrapTokenHash;
      const candidate = request.headers["x-identity-bootstrap-token"];
      if (
        expected === undefined ||
        typeof candidate !== "string" ||
        !bootstrapTokenMatches(candidate, expected)
      )
        return reply.code(403).send({
          error: "invalid_bootstrap_token",
          message: "Identity bootstrap is unavailable",
        });
      const input = request.body as {
        readonly login?: unknown;
        readonly displayName?: unknown;
        readonly password?: unknown;
      } | null;
      if (
        typeof input?.login !== "string" ||
        typeof input.displayName !== "string" ||
        typeof input.password !== "string"
      )
        return reply.code(400).send({
          error: "invalid_input",
          message: "login, displayName and password are required",
        });
      try {
        const principal = await identity.service.bootstrapAdministrator({
          login: input.login,
          displayName: input.displayName,
          password: input.password,
        });
        return reply.code(201).send({ principal });
      } catch (error) {
        if (error instanceof IdentityServiceError)
          return reply
            .code(error.code === "bootstrap_unavailable" ? 409 : 400)
            .send({ error: error.code, message: error.message });
        throw error;
      }
    });

    const ready = async () => {
      // A read that touches storage; the id never exists.
      await identity.service.findAccountById("usr_health_probe");
      return { status: "ready" };
    };
    app.get(`${basePath}/health/ready`, ready);
    if (basePath !== "") app.get("/health/ready", ready);
    app.get(`${basePath}/health/live`, () => ({ status: "live" }));
  } catch (error) {
    await identity.close().catch(() => undefined);
    throw error;
  }
  return {
    app,
    identity,
    async close() {
      await app.close();
      await identity.close();
    },
  };
};
