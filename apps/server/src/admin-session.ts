import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { RequestQuota } from "@nightmoss-identity/http-kit";
import { identityId } from "@nightmoss-identity/identity-core";
import { IdentityServiceError } from "@nightmoss-identity/identity-services";
import {
  requireScopes,
  TokenValidationError,
  type AccessTokenPrincipal,
  type AccessTokenValidator,
} from "@nightmoss-identity/token-validation";
import type { FastifyInstance, FastifyReply, FastifyRequest } from "fastify";
import {
  ADMIN_WEB_CLIENT_ID,
  MANAGEMENT_AUDIENCE,
  MANAGEMENT_SCOPES,
  adminCallbackUri,
  managementResource,
} from "./config.js";
import type { IdentityDirectoryServices } from "./identity.js";

const LOGIN_MODEL = "AdminConsoleLogin";
const SESSION_MODEL = "AdminConsoleSession";
const LOGIN_TTL_SECONDS = 15 * 60;
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

const opaqueToken = (): string => randomBytes(32).toString("base64url");
const digest = (token: string): string =>
  createHash("sha256").update(token).digest("base64url");
const matches = (value: unknown, expected: string): boolean =>
  typeof value === "string" &&
  /^[A-Za-z0-9_-]{43}$/u.test(value) &&
  /^[A-Za-z0-9_-]{43}$/u.test(expected) &&
  timingSafeEqual(Buffer.from(value), Buffer.from(expected));

const readCookie = (request: FastifyRequest, name: string): string | undefined => {
  const values = request.headers.cookie?.split(";").map((item) => item.trim())
    .filter((item) => item.startsWith(`${name}=`));
  if (values?.length !== 1) return undefined;
  const value = values[0]?.slice(name.length + 1);
  return value !== undefined && /^[A-Za-z0-9_-]{43}$/u.test(value)
    ? value
    : undefined;
};

export const createAdminSessions = (
  issuer: URL,
  basePath: string,
  identity: IdentityDirectoryServices,
  accessTokens: AccessTokenValidator,
) => {
  const { database, lifecycle, service } = identity;
  const loginQuota = new RequestQuota(30);
  const issuerId = issuer.href.replace(/\/$/u, "");
  const root = `${basePath}/admin`;
  const redirectUri = adminCallbackUri(issuerId);
  const resource = managementResource(issuerId);
  // The provider permits HTTP only for loopback development.
  const secure = issuer.protocol === "https:";
  const sessionCookie = secure ? "__Host-nightmoss-admin" : "nightmoss-admin";
  const loginCookie = secure ? "__Host-nightmoss-admin-login" : "nightmoss-admin-login";
  const cookie = (name: string, value: string, seconds: number): string =>
    `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${seconds}${secure ? "; Secure" : ""}`;
  const forgetCookie = (reply: FastifyReply, name: string) =>
    reply.header("set-cookie", cookie(name, "", 0));
  const destroy = (model: string, key: string) =>
    database.transaction((r) => r.oauthArtifacts.destroy(model, digest(key)));

  const lookup = async (request: FastifyRequest) => {
    const key = readCookie(request, sessionCookie);
    if (key === undefined) return null;
    const artifact = await database.reads.oauthArtifacts.find(SESSION_MODEL, digest(key));
    if (
      artifact === null ||
      artifact.accountId === undefined ||
      artifact.expiresAt === undefined ||
      Date.parse(artifact.expiresAt) <= Date.now()
    ) return null;
    const { authenticationVersion, administratorVersion, csrfToken } = artifact.payload;
    if (
      typeof authenticationVersion !== "number" ||
      typeof administratorVersion !== "number" ||
      typeof csrfToken !== "string"
    ) return null;
    const [user, currentAdministratorVersion] = await Promise.all([
      service.findAccountById(artifact.accountId),
      lifecycle.administratorAssignmentVersion(artifact.accountId),
    ]);
    if (
      user === null ||
      user.authenticationVersion !== authenticationVersion ||
      currentAdministratorVersion !== administratorVersion
    ) return null;
    const principal: AccessTokenPrincipal = {
      subject: artifact.accountId,
      clientId: ADMIN_WEB_CLIENT_ID,
      audience: MANAGEMENT_AUDIENCE,
      scopes: MANAGEMENT_SCOPES,
      tokenId: artifact.id,
      issuedAt: Math.floor(Date.parse(artifact.createdAt) / 1_000),
      expiresAt: Math.floor(Date.parse(artifact.expiresAt) / 1_000),
      authenticationVersion,
    };
    return {
      principal,
      user: { id: user.subject, displayName: user.displayName },
      csrfToken,
      key,
    };
  };

  const validCsrf = (request: FastifyRequest, csrfToken: string): boolean =>
    request.headers.origin === issuer.origin &&
    matches(request.headers["x-csrf-token"], csrfToken);

  return {
    async authorizeRequest(request: FastifyRequest): Promise<AccessTokenPrincipal> {
      if (readCookie(request, sessionCookie) === undefined)
        return accessTokens.validateBearer(undefined);
      const session = await lookup(request);
      if (session === null)
        throw new TokenValidationError("invalid_access_token", "The console session is invalid");
      if (!SAFE_METHODS.has(request.method) && !validCsrf(request, session.csrfToken))
        throw new IdentityServiceError("forbidden", "A same-origin CSRF token is required");
      return session.principal;
    },

    registerHttp(app: FastifyInstance): void {
      app.register(async (scope) => {
        scope.addHook("onRequest", async (_request, reply) => {
          reply.header("cache-control", "no-store")
            .header("referrer-policy", "no-referrer")
            .header("x-content-type-options", "nosniff");
        });

        scope.get(`${root}/login`, async (request, reply) => {
          loginQuota.consume(request.ip);
          const oldKey = readCookie(request, loginCookie);
          const key = opaqueToken();
          const state = opaqueToken();
          const verifier = opaqueToken();
          const now = new Date();
          await database.transaction(async (r) => {
            if (oldKey !== undefined)
              await r.oauthArtifacts.destroy(LOGIN_MODEL, digest(oldKey));
            await r.oauthArtifacts.upsert({
              model: LOGIN_MODEL,
              id: digest(key),
              payload: { state, verifier },
              expiresAt: new Date(now.getTime() + LOGIN_TTL_SECONDS * 1_000).toISOString(),
              createdAt: now.toISOString(),
              updatedAt: now.toISOString(),
              version: 0,
            });
          });
          const query = new URLSearchParams({
            response_type: "code",
            client_id: ADMIN_WEB_CLIENT_ID,
            redirect_uri: redirectUri,
            scope: ["openid", ...MANAGEMENT_SCOPES].join(" "),
            resource,
            state,
            prompt: "login",
            code_challenge: digest(verifier),
            code_challenge_method: "S256",
          });
          return reply.header("set-cookie", cookie(loginCookie, key, LOGIN_TTL_SECONDS))
            .redirect(`${basePath}/auth?${query}`);
        });

        scope.get<{
          Querystring: { state?: string; code?: string };
        }>(`${root}/callback`, async (request, reply) => {
          const fail = (status: 400 | 403) => {
            reply.code(status);
            if (!request.headers.accept?.includes("text/html")) {
              return reply.send({ error: status === 403 ? "forbidden" : "invalid_console_login" });
            }
            const message = status === 403
              ? "Sign in with an active administrator account to open the console."
              : "This sign-in request is incomplete or expired. Start a new sign-in to continue.";
            return reply.type("text/html").send(
              '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">' +
              '<title>Administrator sign-in</title><main><h1>Administrator sign-in</h1>' +
              '<p>' + message + '</p><a href="./login">Sign in again</a></main></html>',
            );
          };
          const invalid = () => fail(400);
          const key = readCookie(request, loginCookie);
          const { state, code } = request.query;
          if (key === undefined || typeof code !== "string" || code.length === 0)
            return invalid();
          const login = await database.reads.oauthArtifacts.find(LOGIN_MODEL, digest(key));
          if (
            login === null ||
            login.expiresAt === undefined ||
            Date.parse(login.expiresAt) <= Date.now() ||
            typeof login.payload.state !== "string" ||
            typeof login.payload.verifier !== "string" ||
            !matches(state, login.payload.state) ||
            !(await destroy(LOGIN_MODEL, key))
          ) return invalid();
          forgetCookie(reply, loginCookie);

          // Exchange on the local listener, with the provider's standard PKCE,
          // grant validation and rate limits, independent of public DNS or TLS.
          const exchange = await app.inject({
            method: "POST",
            url: `${basePath}/token`,
            remoteAddress: request.ip,
            headers: { "content-type": "application/x-www-form-urlencoded" },
            payload: new URLSearchParams({
              grant_type: "authorization_code",
              client_id: ADMIN_WEB_CLIENT_ID,
              redirect_uri: redirectUri,
              code,
              code_verifier: login.payload.verifier,
              resource,
            }).toString(),
          });
          if (exchange.statusCode !== 200) return invalid();
          const { access_token: accessToken } = exchange.json<{ access_token?: unknown }>();
          if (typeof accessToken !== "string") return invalid();
          let principal: AccessTokenPrincipal;
          try {
            principal = await accessTokens.validate(accessToken);
            requireScopes(principal, MANAGEMENT_SCOPES);
          } catch (error) {
            if (error instanceof TokenValidationError) return invalid();
            throw error;
          }
          const user = await service.findAccountById(principal.subject);
          if (
            principal.clientId !== ADMIN_WEB_CLIENT_ID ||
            user === null ||
            principal.authenticationVersion !== user.authenticationVersion
          ) return fail(403);
          const userId = identityId<"user">(user.subject);
          const administratorVersion = await lifecycle.administratorAssignmentVersion(userId);
          if (administratorVersion === null)
            return fail(403);

          const sessionKey = opaqueToken();
          const startedAt = new Date();
          const expiry = new Date(principal.expiresAt * 1_000);
          const maxAge = Math.floor((expiry.getTime() - startedAt.getTime()) / 1_000);
          if (maxAge <= 0) return invalid();
          const oldKey = readCookie(request, sessionCookie);
          await database.transaction(async (r) => {
            if (oldKey !== undefined)
              await r.oauthArtifacts.destroy(SESSION_MODEL, digest(oldKey));
            await r.oauthArtifacts.upsert({
              model: SESSION_MODEL,
              id: digest(sessionKey),
              accountId: userId,
              payload: {
                authenticationVersion: user.authenticationVersion,
                administratorVersion,
                csrfToken: opaqueToken(),
              },
              expiresAt: expiry.toISOString(),
              createdAt: startedAt.toISOString(),
              updatedAt: startedAt.toISOString(),
              version: 0,
            });
          });
          return reply.header("set-cookie", cookie(sessionCookie, sessionKey, maxAge))
            .redirect(`${root}/`);
        });

        scope.get(`${root}/session`, async (request, reply) => {
          const session = await lookup(request);
          if (session === null)
            return reply.code(401).send({ error: "invalid_session" });
          return reply.send({ user: session.user, csrfToken: session.csrfToken });
        });

        scope.post(`${root}/logout`, async (request, reply) => {
          const session = await lookup(request);
          if (session === null) {
            forgetCookie(reply, sessionCookie);
            return reply.code(401).send({ error: "invalid_session" });
          }
          if (!validCsrf(request, session.csrfToken))
            return reply.code(403).send({ error: "forbidden" });
          await destroy(SESSION_MODEL, session.key);
          forgetCookie(reply, sessionCookie);
          return reply.code(204).send();
        });
      });
    },
  };
};
