import { identityPage } from "@nightmoss-identity/http-kit/identity-page";
import { ApiHttpError, consumePrincipalQuota, errorLogFields, failureWindow, installHttpRequestPolicy } from "@nightmoss-identity/http-kit";
import { IdentityStorageError, identityId, type AuditPageRequest, type UserId } from "@nightmoss-identity/identity-core";
import {
  IdentityServiceError,
  MINIMUM_PASSWORD_LENGTH,
  type ServiceAccountService,
  type IdentityUserLifecycleService,
} from "@nightmoss-identity/identity-services";
import {
  requireScopes,
  TokenValidationError,
  type AccessTokenPrincipal,
  type AccessTokenValidator,
} from "@nightmoss-identity/token-validation";
import { installJsonSchema202012 } from "@nightmoss-identity/http-kit";
import type {
  FastifyError,
  FastifyInstance,
  FastifyRequest,
} from "fastify";

export interface RedemptionRateLimitOptions {
  readonly maximumAttempts: number;
  readonly windowMs: number;
  readonly now?: () => number;
}

interface BrandingPayload {
  readonly accentColor?: string;
  readonly logoPngBase64?: string;
}

interface RegistryManagement {
  applicationBranding(id: string): Promise<BrandingPayload>;
  setApplicationBranding(actor: UserId, id: string, value?: BrandingPayload): Promise<void>;
  resourceAccess(name: string): Promise<object>;
  personAccess(userId: UserId): Promise<object>;
  setAccessMode(actor: UserId, name: string, mode: unknown): Promise<object>;
  setAssignment(actor: UserId, name: string, userId: UserId, assigned: boolean): Promise<object>;
  listResources(): Promise<{ readonly items: readonly object[] }>;
  listApplications(): Promise<{ readonly items: readonly object[] }>;
  saveResource(actor: UserId, body: unknown, name?: string): Promise<object>;
  saveApplication(actor: UserId, body: unknown, clientId?: string): Promise<object>;
}

export interface IdentityManagementApiOptions {
  readonly allowedClientIds?: readonly string[];
  readonly registry?: RegistryManagement;
  readonly users: IdentityUserLifecycleService;
  readonly serviceAccounts?: ServiceAccountService;
  readonly accessTokens: AccessTokenValidator;
  /** Optional browser authentication, used only without an Authorization header. */
  readonly authorizeBrowserRequest?: (request: FastifyRequest) => Promise<AccessTokenPrincipal>;
  readonly rateLimit?: Partial<RedemptionRateLimitOptions>;
  /**
   * Path prefix of the routes, normally the path of the issuer URL.
   * Defaults to `/identity`; use an empty string for an issuer at the origin.
   */
  readonly basePath?: string;
}

interface ProblemError extends Error {
  readonly statusCode: number;
  readonly code: string;
}

const escapeHtml = (value: string): string =>
  value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");

const credentialSetupPage = (input: {
  readonly error?: string;
  readonly complete?: boolean;
} = {}): string => identityPage("Set up your account", `
  <h1>${input.complete === true ? "Account ready" : "Set up your account"}</h1>
  ${input.complete === true
    ? "<p>Your password is set. Return to the application you were signing in to and sign in with it.</p>"
    : `<p>Use the one-time setup or recovery credential supplied by your administrator, then choose your own password.</p>
      ${input.error === undefined ? "" : `<p class="error" role="alert">${escapeHtml(input.error)}</p>`}
      <form method="post" action="">
        <label>One-time credential <input name="credential" autocomplete="one-time-code" required minlength="40" maxlength="128"></label>
        <label>New password <input type="password" name="password" autocomplete="new-password" required minlength="${MINIMUM_PASSWORD_LENGTH}" maxlength="1024"></label>
        <label>Confirm password <input type="password" name="confirmation" autocomplete="new-password" required minlength="${MINIMUM_PASSWORD_LENGTH}" maxlength="1024"></label>
        <button type="submit">Set password</button>
      </form>`}
`);

const userSchema = {
  type: "object",
  properties: {
    id: { type: "string", minLength: 3, maxLength: 200 },
    login: { type: "string", minLength: 3, maxLength: 254 },
    displayName: { type: "string", minLength: 1, maxLength: 100 },
    status: { enum: ["pending-setup", "active", "disabled"] },
    kind: { enum: ["human", "service"] },
    createdAt: { type: "string" },
    updatedAt: { type: "string" },
    version: { type: "integer", minimum: 0 },
  },
  required: [
    "id",
    "login",
    "displayName",
    "status",
    "kind",
    "createdAt",
    "updatedAt",
    "version",
  ],
  additionalProperties: false,
} as const;

const auditEventSchema = {
  type: "object",
  properties: {
    id: { type: "string", minLength: 3, maxLength: 200 },
    type: { type: "string", minLength: 1, maxLength: 200 },
    actorId: { type: "string", minLength: 3, maxLength: 200 },
    // Also holds resource names, which may be a single character.
    subjectId: { type: "string", minLength: 1, maxLength: 200 },
    occurredAt: { type: "string" },
    data: { type: "object", additionalProperties: true },
  },
  required: ["id", "type", "occurredAt", "data"],
  additionalProperties: false,
} as const;

const problemSchema = {
  type: "object",
  properties: {
    type: { type: "string" },
    title: { type: "string" },
    status: { type: "integer" },
    code: { type: "string" },
    detail: { type: "string" },
    traceId: { type: "string" },
    requestId: { type: "string" },
    instance: { type: "string" },
  },
  required: ["type", "title", "status", "code", "detail", "instance"],
  additionalProperties: false,
} as const;

const errorResponses = {
  400: problemSchema,
  401: problemSchema,
  403: problemSchema,
  404: problemSchema,
  409: problemSchema,
  412: problemSchema,
  429: problemSchema,
  500: problemSchema,
} as const;

class IdentityApiError extends Error implements ProblemError {
  public constructor(
    public readonly statusCode: number,
    public readonly code: string,
    message: string,
  ) {
    super(message);
    this.name = "IdentityApiError";
  }
}

/** Wrong current passwords per account within 15 minutes, as at sign-in. */
const PASSWORD_FAILURE_LIMIT = 10;

class RedemptionLimiter {
  readonly #maximum: number;
  readonly #windowMs: number;
  readonly #now: () => number;
  readonly #buckets = new Map<string, { start: number; attempts: number }>();

  public constructor(options: Partial<RedemptionRateLimitOptions> = {}) {
    this.#maximum = options.maximumAttempts ?? 10;
    this.#windowMs = options.windowMs ?? 60_000;
    this.#now = options.now ?? Date.now;
    if (
      !Number.isSafeInteger(this.#maximum) ||
      this.#maximum < 1 ||
      this.#maximum > 10_000 ||
      !Number.isSafeInteger(this.#windowMs) ||
      this.#windowMs < 1_000 ||
      this.#windowMs > 24 * 60 * 60_000
    )
      throw new TypeError("Invalid Identity redemption rate limit");
  }

  public consume(key: string): void {
    const now = this.#now();
    const current = this.#buckets.get(key);
    if (current === undefined || now - current.start >= this.#windowMs) {
      this.#buckets.set(key, { start: now, attempts: 1 });
      return;
    }
    if (current.attempts >= this.#maximum)
      throw new IdentityApiError(
        429,
        "rate_limited",
        "Too many credential redemption attempts",
      );
    current.attempts += 1;
  }
}

export async function registerIdentityManagementApi(
  app: FastifyInstance,
  options: IdentityManagementApiOptions,
): Promise<void> {
  const base = (options.basePath ?? "/identity").replace(/\/$/u, "");
  installHttpRequestPolicy(app);
  installJsonSchema202012(app);
  const limiter = new RedemptionLimiter(options.rateLimit);
  const passwordFailures = failureWindow(PASSWORD_FAILURE_LIMIT);
  await app.register(async (scope) => {
    if (!scope.hasContentTypeParser("application/x-www-form-urlencoded")) {
      scope.addContentTypeParser(
        "application/x-www-form-urlencoded",
        { parseAs: "string" },
        (_request, body, done) => done(null, body),
      );
    }
    scope.addHook("onSend", (request, reply, payload, done) => {
      reply.header("cache-control", "no-store");
      reply.header("pragma", "no-cache");
      reply.header("x-request-id", request.id);
      reply.header("x-trace-id", request.id);
      reply.header("x-content-type-options", "nosniff");
      done(null, payload);
    });
    scope.setErrorHandler((rawError: FastifyError | Error, request, reply) => {
      if (rawError instanceof ApiHttpError || ("code" in rawError && String(rawError.code).startsWith("FST_ERR_") && !("validation" in rawError)))
        throw rawError;
      const error = mapError(rawError);
      // The response hides the cause, so the log is the only place to find it.
      if (error.statusCode === 500) request.log.error(errorLogFields(rawError), "Request failed");
      reply.type("application/problem+json").code(error.statusCode).send({
        type: `urn:nightmoss:identity:error:${error.code}`,
        title: error.code.replaceAll("_", " "),
        status: error.statusCode,
        code: error.code,
        detail:
          error.statusCode === 500 ? "Internal server error" : error.code.replaceAll("_", " "),
        instance: request.routeOptions.url ?? "/",
        requestId: request.id,
        traceId: request.id,
      });
    });

    // Setup pages use a same-origin referrer policy: under "no-referrer" Chromium
    // posts the form with `Origin: null`, which the origin policy rejects.
    scope.get(`${base}/setup`, async (_request, reply) =>
      reply
        .header("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        .header("referrer-policy", "same-origin")
        .type("text/html; charset=utf-8")
        .send(credentialSetupPage()));

    scope.post<{ Body: string }>(
      `${base}/setup`,
      async (request, reply) => {
        const form = new URLSearchParams(request.body);
        const credential = form.get("credential") ?? "";
        const password = form.get("password") ?? "";
        const confirmation = form.get("confirmation") ?? "";
        if (password !== confirmation) {
          return reply
            .header("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        .header("referrer-policy", "same-origin")
            .type("text/html; charset=utf-8")
            .code(400)
            .send(credentialSetupPage({ error: "The passwords do not match." }));
        }
        try {
          limiter.consume(request.ip);
          await options.users.redeemCredential({ credential, password });
          return reply
            .header("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        .header("referrer-policy", "same-origin")
            .type("text/html; charset=utf-8")
            .send(credentialSetupPage({ complete: true }));
        } catch (reason) {
          const error = mapError(reason as Error);
          if (error.statusCode === 500) request.log.error(errorLogFields(reason), "Request failed");
          return reply
            .header("content-security-policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        .header("referrer-policy", "same-origin")
            .type("text/html; charset=utf-8")
            .code(error.statusCode)
            .send(credentialSetupPage({
              error:
                error.statusCode === 500
                  ? "The credential could not be redeemed."
                  : error.message,
            }));
        }
      },
    );

    const registry = options.registry;
    if (registry !== undefined) {
      const brandingPath = `${base}/v1/application-branding`;
      const brandingQuery = {
        type: "object", required: ["clientId"],
        properties: { clientId: { type: "string", minLength: 1, maxLength: 2048 } },
        additionalProperties: false,
      };
      type BrandingRequest = { Querystring: { clientId: string }; Body: BrandingPayload };
      scope.get<BrandingRequest>(brandingPath, { schema: { querystring: brandingQuery } }, async request => {
        await requireAdministrator(request, options, "identity:users:read");
        return registry.applicationBranding(request.query.clientId);
      });
      scope.put<BrandingRequest>(brandingPath, {
        bodyLimit: 96 * 1024,
        schema: {
          querystring: brandingQuery,
          body: {
            type: "object", additionalProperties: false,
            properties: {
              accentColor: { type: "string", pattern: "^#[a-fA-F0-9]{6}$", maxLength: 7 },
              logoPngBase64: { type: "string", maxLength: 87384 },
            },
          },
        },
      }, async (request, reply) => {
        const actor = await requireAdministrator(request, options, "identity:users:write");
        await registry.setApplicationBranding(actor, request.query.clientId, request.body);
        return reply.code(204).send();
      });
      scope.delete<BrandingRequest>(brandingPath, { schema: { querystring: brandingQuery } }, async (request, reply) => {
        const actor = await requireAdministrator(request, options, "identity:users:write");
        await registry.setApplicationBranding(actor, request.query.clientId);
        return reply.code(204).send();
      });
      const accessPath = `${base}/v1/resources/:name/access`;
      scope.get<{ Params: { name: string } }>(accessPath, async request => {
        await requireAdministrator(request, options, "identity:users:read");
        return registry.resourceAccess(request.params.name);
      });
      scope.get<{ Params: { id: string } }>(`${base}/v1/users/:id/resource-access`, async request => {
        await requireAdministrator(request, options, "identity:users:read");
        return registry.personAccess(userId(request.params.id));
      });
      scope.put<{ Params: { name: string }; Body: { mode: string } }>(accessPath, {
        schema: { body: { type: "object", properties: { mode: { enum: ["assigned", "all-people"] } }, required: ["mode"], additionalProperties: false } },
      }, async request => {
        const actor = await requireAdministrator(request, options, "identity:users:write");
        return registry.setAccessMode(actor, request.params.name, request.body.mode);
      });
      scope.route<{ Params: { name: string; id: string } }>({
        method: ["PUT", "DELETE"], url: `${accessPath}/:id`,
        async handler(request) {
          const actor = await requireAdministrator(request, options, "identity:users:write");
          return registry.setAssignment(actor, request.params.name, userId(request.params.id), request.method === "PUT");
        },
      });
      for (const [collection, list, save] of [
        ["resources", registry.listResources.bind(registry), registry.saveResource.bind(registry)],
        ["applications", registry.listApplications.bind(registry), registry.saveApplication.bind(registry)],
      ] as const) {
        const path = `${base}/v1/${collection}`;
        scope.get(path, async (request) => {
          await requireAdministrator(request, options, "identity:users:read");
          return list();
        });
        scope.post(path, async (request, reply) => {
          const actor = await requireAdministrator(request, options, "identity:users:write");
          return reply.code(201).send(await save(actor, request.body));
        });
        scope.patch<{ Params: { id: string } }>(`${path}/:id`, async (request) => {
          const actor = await requireAdministrator(request, options, "identity:users:write");
          return save(actor, request.body, request.params.id);
        });
      }
    }

    scope.get<{
      Querystring: { limit?: string; after?: string };
    }>(
      `${base}/v1/users`,
      {
        schema: {
          querystring: {
            type: "object",
            properties: {
              limit: { type: "string", pattern: "^(?:[1-9]|[1-9][0-9]|1[0-9]{2}|200)$" },
              after: { type: "string", minLength: 1, maxLength: 2048 },
            },
            additionalProperties: false,
          },
          response: {
            200: {
              type: "object",
              properties: {
                items: { type: "array", items: userSchema },
                nextCursor: { type: "string" },
              },
              required: ["items"],
              additionalProperties: false,
            },
            ...errorResponses,
          },
        },
      },
      async (request) => {
        const actor = await requireAdministrator(
          request,
          options,
          "identity:users:read",
        );
        return options.users.listUsers(actor, {
          limit:
            request.query.limit === undefined
              ? 50
              : Number(request.query.limit),
          ...(request.query.after === undefined
            ? {}
            : { after: request.query.after }),
        });
      },
    );

    scope.get<{
      Querystring: {
        limit?: string;
        after?: string;
        order?: AuditPageRequest["order"];
      };
    }>(
      `${base}/v1/audit`,
      {
        schema: {
          querystring: {
            type: "object",
            properties: {
              limit: {
                type: "string",
                pattern: "^(?:[1-9]|[1-9][0-9]|1[0-9]{2}|200)$",
              },
              after: { type: "string", minLength: 1, maxLength: 2048 },
              order: { enum: ["asc", "desc"] },
            },
            additionalProperties: false,
          },
          response: {
            200: {
              type: "object",
              properties: {
                items: { type: "array", items: auditEventSchema },
                nextCursor: { type: "string" },
              },
              required: ["items"],
              additionalProperties: false,
            },
            ...errorResponses,
          },
        },
      },
      async (request) => {
        const actor = await requireAdministrator(
          request,
          options,
          "identity:users:read",
        );
        return options.users.listAuditEvents(actor, {
          limit:
            request.query.limit === undefined
              ? 50
              : Number(request.query.limit),
          ...(request.query.after === undefined
            ? {}
            : { after: request.query.after }),
          order: request.query.order ?? "asc",
        });
      },
    );

    scope.get<{ Params: { userId: string } }>(
      `${base}/v1/users/:userId`,
      {
        schema: {
          params: idParams,
          response: { 200: userSchema, ...errorResponses },
        },
      },
      async (request) => {
        const actor = await requireAdministrator(
          request,
          options,
          "identity:users:read",
        );
        return options.users.getUser(actor, userId(request.params.userId));
      },
    );

    scope.post<{
      Body: { login: string; displayName: string };
    }>(
      `${base}/v1/users`,
      {
        schema: {
          body: {
            type: "object",
            properties: {
              login: { type: "string", minLength: 3, maxLength: 254 },
              displayName: { type: "string", minLength: 1, maxLength: 100 },
            },
            required: ["login", "displayName"],
            additionalProperties: false,
          },
          response: { 201: issuedSchema, ...errorResponses },
        },
      },
      async (request, reply) => {
        const actor = await requireAdministrator(
          request,
          options,
          "identity:users:write",
        );
        const issued = await options.users.createPendingUser({
          actorId: actor,
          login: request.body.login,
          displayName: request.body.displayName,
        });
        return reply.code(201).send(issued);
      },
    );

    if (options.serviceAccounts !== undefined) {
      scope.post<{ Body: { displayName: string } }>(
        `${base}/v1/service-accounts`,
        {
          schema: {
            body: {
              type: "object",
              properties: {
                displayName: { type: "string", minLength: 1, maxLength: 100 },
              },
              required: ["displayName"],
              additionalProperties: false,
            },
            response: { 201: userSchema, ...errorResponses },
          },
        },
        async (request, reply) => {
          const actor = await requireAdministrator(
            request,
            options,
            "identity:users:write",
          );
          return reply.code(201).send(
            await options.serviceAccounts!.createServiceAccount({
              actorId: actor,
              displayName: request.body.displayName,
            }),
          );
        },
      );

      scope.get<{
        Params: { userId: string };
        Querystring: { limit?: string; after?: string };
      }>(
        `${base}/v1/service-accounts/:userId/clients`,
        {
          schema: {
            params: idParams,
            querystring: {
              type: "object",
              properties: {
                limit: {
                  type: "string",
                  pattern: "^(?:[1-9]|[1-9][0-9]|1[0-9]{2}|200)$",
                },
                after: { type: "string", minLength: 1, maxLength: 2048 },
              },
              additionalProperties: false,
            },
            response: {
              200: {
                type: "object",
                properties: {
                  items: { type: "array", items: managedClientSchema },
                  nextCursor: { type: "string" },
                },
                required: ["items"],
                additionalProperties: false,
              },
              ...errorResponses,
            },
          },
        },
        async (request) => {
          const actor = await requireAdministrator(
            request,
            options,
            "identity:users:read",
          );
          return options.serviceAccounts!.listClients({
            actorId: actor,
            serviceAccountId: userId(request.params.userId),
            page: {
              limit:
                request.query.limit === undefined
                  ? 50
                  : Number(request.query.limit),
              ...(request.query.after === undefined
                ? {}
                : { after: request.query.after }),
            },
          });
        },
      );

      scope.post<{
        Params: { userId: string };
        Body: {
          clientName: string;
          resource: string;
          scopes: string[];
        };
      }>(
        `${base}/v1/service-accounts/:userId/clients`,
        {
          schema: {
            params: idParams,
            body: {
              type: "object",
              properties: {
                clientName: { type: "string", minLength: 1, maxLength: 200 },
                // Name of a resource registered for service accounts; the
                // service rejects unknown names and scopes.
                resource: { type: "string", pattern: "^[a-z][a-z0-9-]{0,62}$" },
                scopes: {
                  type: "array",
                  minItems: 1,
                  maxItems: 32,
                  uniqueItems: true,
                  items: {
                    type: "string",
                    pattern: "^[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,128}$",
                  },
                },
              },
              required: ["clientName", "resource", "scopes"],
              additionalProperties: false,
            },
            response: { 201: confidentialClientSchema, ...errorResponses },
          },
        },
        async (request, reply) => {
          const actor = await requireAdministrator(
            request,
            options,
            "identity:users:write",
          );
          return reply.code(201).send(
            await options.serviceAccounts!.createClient({
              actorId: actor,
              serviceAccountId: userId(request.params.userId),
              clientName: request.body.clientName,
              resource: request.body.resource,
              scopes: request.body.scopes,
            }),
          );
        },
      );

      for (const operation of ["rotate-secret", "revoke"] as const) {
        scope.route<{
          Params: { clientId: string };
        }>({
          method: operation === "revoke" ? "DELETE" : "POST",
          url: `${base}/v1/clients/:clientId/${operation}`,
          schema: {
            params: clientIdParams,
            response:
              operation === "revoke"
                ? { 204: { type: "null" }, ...errorResponses }
                : { 201: confidentialClientSchema, ...errorResponses },
          },
          handler: async (request, reply) => {
            const actor = await requireAdministrator(
              request,
              options,
              "identity:users:write",
            );
            if (operation === "rotate-secret")
              return reply.code(201).send(
                await options.serviceAccounts!.rotateClientSecret({
                  actorId: actor,
                  clientId: request.params.clientId,
                }),
              );
            await options.serviceAccounts!.revokeClient({
              actorId: actor,
              clientId: request.params.clientId,
            });
            return reply.code(204).send();
          },
        });
      }
    }

    scope.patch<{
      Params: { userId: string };
      Headers: { "if-match"?: string };
      Body: { login?: string; displayName?: string };
    }>(
      `${base}/v1/users/:userId`,
      {
        schema: {
          params: idParams,
          headers: ifMatchHeaders,
          body: {
            type: "object",
            properties: {
              login: { type: "string", minLength: 3, maxLength: 254 },
              displayName: { type: "string", minLength: 1, maxLength: 100 },
            },
            minProperties: 1,
            additionalProperties: false,
          },
          response: { 200: userSchema, ...errorResponses },
        },
      },
      async (request) => {
        const actor = await requireAdministrator(
          request,
          options,
          "identity:users:write",
        );
        return options.users.updateUser({
          actorId: actor,
          userId: userId(request.params.userId),
          expectedVersion: expectedVersion(request.headers["if-match"]),
          ...(request.body.login === undefined
            ? {}
            : { login: request.body.login }),
          ...(request.body.displayName === undefined
            ? {}
            : { displayName: request.body.displayName }),
        });
      },
    );

    scope.route<{ Params: { userId: string } }>({
      method: ["GET", "PUT", "DELETE"],
      url: `${base}/v1/users/:userId/administrator`,
      schema: { params: idParams },
      async handler(request, reply) {
        const reading = request.method === "GET" || request.method === "HEAD";
        const actorId = await requireAdministrator(request, options, reading ? "identity:users:read" : "identity:users:write");
        const id = userId(request.params.userId);
        if (reading) return { administrator: await options.users.isAdministrator(id) };
        if (request.method === "PUT") await options.users.assignAdministrator({ actorId, userId: id });
        else await options.users.revokeAdministrator({ actorId, userId: id });
        return reply.code(204).send();
      },
    });

    for (const operation of ["disable", "reenable", "recovery"] as const) {
      scope.post<{ Params: { userId: string } }>(
        `${base}/v1/users/:userId/${operation}`,
        {
          schema: {
            params: idParams,
            response: {
              200: operation === "recovery" ? issuedSchema : userSchema,
              ...errorResponses,
            },
          },
        },
        async (request) => {
          const actor = await requireAdministrator(
            request,
            options,
            "identity:users:write",
          );
          const target = userId(request.params.userId);
          if (operation === "disable")
            return options.users.disableUser({
              actorId: actor,
              userId: target,
            });
          if (operation === "reenable")
            return options.users.reenableUser({
              actorId: actor,
              userId: target,
            });
          return options.users.startPasswordRecovery({
            actorId: actor,
            userId: target,
          });
        },
      );
    }

    scope.post<{
      Body: { credential: string; password: string };
    }>(
      `${base}/v1/credentials/redeem`,
      {
        schema: {
          body: {
            type: "object",
            properties: {
              credential: { type: "string", minLength: 40, maxLength: 128 },
              password: {
                type: "string",
                minLength: MINIMUM_PASSWORD_LENGTH,
                maxLength: 1024,
              },
            },
            required: ["credential", "password"],
            additionalProperties: false,
          },
          response: { 200: userSchema, ...errorResponses },
        },
      },
      async (request) => {
        limiter.consume(request.ip);
        return options.users.redeemCredential(request.body);
      },
    );

    scope.post<{
      Body: { currentPassword: string; newPassword: string };
    }>(
      `${base}/v1/me/password`,
      {
        schema: {
          body: {
            type: "object",
            properties: {
              currentPassword: {
                type: "string",
                minLength: 1,
                maxLength: 1024,
              },
              newPassword: {
                type: "string",
                minLength: MINIMUM_PASSWORD_LENGTH,
                maxLength: 1024,
              },
            },
            required: ["currentPassword", "newPassword"],
            additionalProperties: false,
          },
          response: {
            204: { type: "null" },
            ...errorResponses,
          },
        },
      },
      async (request, reply) => {
        const principal = await requireToken(
          request,
          options,
          "identity:users:write",
        );
        if (passwordFailures.blocked(principal.subject))
          throw new IdentityApiError(
            429,
            "rate_limited",
            "Too many wrong passwords",
          );
        // Counted before the check, so parallel guesses cannot exceed the limit.
        passwordFailures.fail(principal.subject);
        try {
          await options.users.changePassword({
            userId: userId(principal.subject),
            currentPassword: request.body.currentPassword,
            newPassword: request.body.newPassword,
          });
        } catch (error) {
          if (
            !(error instanceof IdentityServiceError) ||
            error.code !== "invalid_credentials"
          )
            passwordFailures.forgive(principal.subject);
          throw error;
        }
        passwordFailures.clear(principal.subject);
        return reply.code(204).send();
      },
    );
  });
}

const idParams = {
  type: "object",
  properties: {
    userId: { type: "string", minLength: 3, maxLength: 200 },
  },
  required: ["userId"],
  additionalProperties: false,
} as const;

const clientIdParams = {
  type: "object",
  properties: {
    clientId: { type: "string", minLength: 3, maxLength: 200 },
  },
  required: ["clientId"],
  additionalProperties: false,
} as const;

const ifMatchHeaders = {
  type: "object",
  properties: {
    "if-match": { type: "string", pattern: '^"[0-9]+"$' },
  },
  required: ["if-match"],
  additionalProperties: true,
} as const;

const issuedSchema = {
  type: "object",
  properties: {
    credential: { type: "string" },
    purpose: { enum: ["setup", "recovery"] },
    expiresAt: { type: "string" },
    user: userSchema,
  },
  required: ["credential", "purpose", "expiresAt", "user"],
  additionalProperties: false,
} as const;

const confidentialClientSchema = {
  type: "object",
  properties: {
    clientId: { type: "string" },
    clientSecret: { type: "string" },
    serviceAccountId: { type: "string" },
    resource: { type: "string" },
    scopes: { type: "array", items: { type: "string" } },
  },
  required: [
    "clientId",
    "clientSecret",
    "serviceAccountId",
    "resource",
    "scopes",
  ],
  additionalProperties: false,
} as const;

const managedClientSchema = {
  type: "object",
  properties: {
    clientId: { type: "string" },
    clientName: { type: "string" },
    serviceAccountId: { type: "string" },
    resource: { type: "string" },
    scopes: { type: "array", items: { type: "string" } },
    createdAt: { type: "string" },
    updatedAt: { type: "string" },
    version: { type: "integer", minimum: 0 },
  },
  required: [
    "clientId",
    "clientName",
    "serviceAccountId",
    "resource",
    "scopes",
    "createdAt",
    "updatedAt",
    "version",
  ],
  additionalProperties: false,
} as const;

async function requireToken(
  request: FastifyRequest,
  options: IdentityManagementApiOptions,
  scope: "identity:users:read" | "identity:users:write",
): Promise<AccessTokenPrincipal> {
  const principal = await (
    request.headers.authorization === undefined && options.authorizeBrowserRequest !== undefined
      ? options.authorizeBrowserRequest(request)
      : options.accessTokens.validateBearer(request.headers.authorization)
  );
  if (options.allowedClientIds && !options.allowedClientIds.includes(principal.clientId))
    throw new IdentityApiError(403, "forbidden", "Client is not authorized for the management API");
  consumePrincipalQuota(request, principal.subject);
  requireScopes(principal, [scope]);
  return principal;
}

async function requireAdministrator(
  request: FastifyRequest,
  options: IdentityManagementApiOptions,
  scope: "identity:users:read" | "identity:users:write",
): Promise<UserId> {
  const principal = await requireToken(request, options, scope);
  const actor = userId(principal.subject);
  if (!(await options.users.isAdministrator(actor)))
    throw new IdentityApiError(
      403,
      "forbidden",
      "Identity administrator authority is required",
    );
  return actor;
}

function userId(value: string): UserId {
  try {
    return identityId<"user">(value);
  } catch {
    throw new IdentityApiError(404, "not_found", "User not found");
  }
}

function expectedVersion(value: string | undefined): number {
  const matched = value === undefined ? null : /^"(\d+)"$/u.exec(value);
  const parsed = matched?.[1] === undefined ? NaN : Number(matched[1]);
  if (!Number.isSafeInteger(parsed))
    throw new IdentityApiError(
      412,
      "precondition_failed",
      "A valid strong If-Match version is required",
    );
  return parsed;
}

function mapError(error: FastifyError | Error): ProblemError {
  if (error instanceof IdentityApiError) return error;
  if (error instanceof TokenValidationError)
    return new IdentityApiError(
      error.code === "insufficient_scope" ||
      error.code === "wrong_audience"
        ? 403
        : 401,
      error.code,
      error.message,
    );
  if (error instanceof IdentityServiceError) {
    const status =
      error.code === "forbidden"
        ? 403
        : error.code === "not_found"
          ? 404
          : error.code === "conflict"
            ? 409
            : 400;
    return new IdentityApiError(status, error.code, error.message);
  }
  if (error instanceof IdentityStorageError && error.code === "invalid_cursor")
    return new IdentityApiError(400, error.code, error.message);
  if ("validation" in error)
    return new IdentityApiError(400, "invalid_request", "Request is invalid");
  return new IdentityApiError(500, "internal_error", "Internal server error");
}
