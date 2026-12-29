import {
  createServer,
  request as httpRequest,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type OutgoingHttpHeaders,
  type Server,
  type ServerResponse,
} from "node:http";
import { request as httpsRequest } from "node:https";
import { errorLogFields } from "@nightmoss-identity/http-kit/error-log";
import {
  KeySourceUnavailableError,
  TokenValidationError,
  requireScopes,
  type AccessTokenPrincipal,
  type AccessTokenValidator,
} from "@nightmoss-identity/token-validation";
import type { GatewayConfiguration } from "./config.js";
import { RequestLimiter, SessionOwners } from "./sessions.js";

export type FailureReason =
  | "internal_error"
  | "session_refused"
  | "signing_keys_unavailable"
  | "upstream_failed"
  | "upstream_refused_credential"
  | "upstream_timeout";

interface RequestFailure {
  readonly reason: FailureReason;
  /** The error and what caused it, without messages. */
  readonly causes?: readonly ReturnType<typeof errorLogFields>["err"][];
}

export interface AccessLogEntry {
  readonly event: "mcp.request";
  readonly method: string;
  readonly status: number;
  readonly durationMs: number;
  readonly subject?: string;
  readonly clientId?: string;
  /** The client went away before the response was complete. */
  readonly aborted?: true;
  /** Why the gateway answered with a 5xx status of its own. */
  readonly failure?: RequestFailure;
}

export interface GatewayOptions {
  readonly configuration: GatewayConfiguration;
  readonly validator: AccessTokenValidator;
  readonly log?: (entry: AccessLogEntry) => void;
  readonly now?: () => number;
  readonly upstreamIdleTimeoutMs?: number;
  readonly expiryGraceMs?: number;
}

const MAXIMUM_BODY_BYTES = 2 * 1_024 * 1_024;
const CONCURRENT_REQUESTS = 16;
// Clients register themselves, so limits per client alone could be multiplied
// at will. An account gets this many times the limits of one client.
const ACCOUNT_LIMIT_FACTOR = 4;
const SESSION_IDLE_MS = 60 * 60_000;
const SESSIONS_PER_ACCOUNT = 100;
const MAXIMUM_SESSIONS = 10_000;
// Lets a call that is already running finish when its token expires.
const EXPIRY_GRACE_MS = 60_000;
const MAXIMUM_TIMER_MS = 2 ** 31 - 1;
const METHODS = new Set(["GET", "POST", "DELETE"]);
const SESSION_HEADER = "mcp-session-id";
const WELL_KNOWN = "/.well-known/oauth-protected-resource";

// Everything else stays behind, above all Authorization, Cookie, Origin and
// forwarding headers. The same rule applies to what the upstream answers.
const REQUEST_HEADERS = new Set(["accept", "content-type", "last-event-id"]);
const RESPONSE_HEADERS = new Set([
  "allow",
  "cache-control",
  "content-length",
  "content-type",
  "retry-after",
]);

function pick(
  headers: IncomingHttpHeaders,
  allowed: ReadonlySet<string>,
): OutgoingHttpHeaders {
  const picked: OutgoingHttpHeaders = {};
  for (const [name, value] of Object.entries(headers))
    if (value !== undefined && (allowed.has(name) || name.startsWith("mcp-")))
      picked[name] = value;
  return picked;
}

class BodyTooLarge extends Error {}

async function readBody(request: IncomingMessage): Promise<Buffer> {
  if (Number(request.headers["content-length"] ?? 0) > MAXIMUM_BODY_BYTES)
    throw new BodyTooLarge();
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of request as AsyncIterable<Buffer>) {
    // Keep reading but store nothing more: closing the connection during the
    // upload would hide the 413 from the client.
    size += chunk.length;
    if (size <= MAXIMUM_BODY_BYTES) chunks.push(chunk);
  }
  if (size > MAXIMUM_BODY_BYTES) throw new BodyTooLarge();
  return Buffer.concat(chunks);
}

function answer(
  request: IncomingMessage,
  response: ServerResponse,
  status: number,
  body: unknown,
  headers: OutgoingHttpHeaders = {},
): void {
  if (response.headersSent || response.destroyed) {
    response.destroy();
    return;
  }
  const text = JSON.stringify(body);
  response.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(text),
    "cache-control": "no-store",
    "x-content-type-options": "nosniff",
    ...headers,
  });
  response.end(text);
  // Drain what was not read, so that a kept-alive connection stays usable.
  if (!request.destroyed) request.resume();
}

const MAXIMUM_CAUSES = 5;

function requestFailure(reason: FailureReason, error?: unknown): RequestFailure {
  if (error === undefined) return { reason };
  const causes = [];
  for (
    let cause: unknown = error;
    cause !== undefined && causes.length < MAXIMUM_CAUSES;
    cause = cause instanceof Error ? cause.cause : undefined
  )
    causes.push(errorLogFields(cause).err);
  return { reason, causes };
}

function rpcError(message: string): object {
  return { jsonrpc: "2.0", id: null, error: { code: -32_000, message } };
}

export function createGateway(options: GatewayOptions): Server {
  const { configuration, validator } = options;
  const now = options.now ?? Date.now;
  const log = options.log ?? (() => undefined);
  const upstreamIdleTimeoutMs = options.upstreamIdleTimeoutMs ?? 90_000;
  const expiryGraceMs = options.expiryGraceMs ?? EXPIRY_GRACE_MS;
  const sessions = new SessionOwners(
    SESSION_IDLE_MS,
    SESSIONS_PER_ACCOUNT,
    MAXIMUM_SESSIONS,
    now,
  );
  const clientLimiter = new RequestLimiter(
    configuration.requestsPerMinute,
    CONCURRENT_REQUESTS,
    now,
  );
  const accountLimiter = new RequestLimiter(
    configuration.requestsPerMinute * ACCOUNT_LIMIT_FACTOR,
    CONCURRENT_REQUESTS * ACCOUNT_LIMIT_FACTOR,
    now,
  );
  const endpoint = configuration.resource.pathname;
  const metadataPath = `${WELL_KNOWN}${endpoint}`;
  const metadataUrl = `${configuration.resource.origin}${metadataPath}`;
  const metadata = {
    resource: configuration.resource.href,
    resource_name: configuration.resourceName,
    authorization_servers: [configuration.issuer],
    scopes_supported: configuration.scopes,
    bearer_methods_supported: ["header"],
  };
  const send =
    configuration.upstream.protocol === "https:" ? httpsRequest : httpRequest;

  // Read once the response is closed, when the request is logged.
  const failures = new WeakMap<ServerResponse, RequestFailure>();

  const challenge = (error?: string): OutgoingHttpHeaders => ({
    "www-authenticate": `Bearer ${[
      ...(error === undefined ? [] : [`error="${error}"`]),
      `resource_metadata="${metadataUrl}"`,
      `scope="${configuration.scopes.join(" ")}"`,
    ].join(", ")}`,
  });

  const authenticate = async (
    request: IncomingMessage,
    response: ServerResponse,
  ): Promise<AccessTokenPrincipal | undefined> => {
    try {
      const principal = await validator.validateBearer(
        request.headers.authorization,
      );
      requireScopes(principal, configuration.scopes);
      return principal;
    } catch (error) {
      if (error instanceof KeySourceUnavailableError) {
        failures.set(response, requestFailure("signing_keys_unavailable", error));
        answer(
          request,
          response,
          503,
          { error: "temporarily_unavailable" },
          { "retry-after": "10" },
        );
        return undefined;
      }
      if (!(error instanceof TokenValidationError)) throw error;
      if (error.code === "insufficient_scope")
        answer(
          request,
          response,
          403,
          { error: "insufficient_scope" },
          challenge("insufficient_scope"),
        );
      else if (error.code === "missing_bearer_token")
        answer(request, response, 401, { error: "unauthorized" }, challenge());
      else
        answer(
          request,
          response,
          401,
          { error: "invalid_token" },
          challenge("invalid_token"),
        );
      return undefined;
    }
  };

  const forward = (
    request: IncomingMessage,
    response: ServerResponse,
    body: Buffer,
    owner: string,
    principal: AccessTokenPrincipal,
  ): Promise<void> =>
    new Promise((resolve) => {
      const session = request.headers[SESSION_HEADER] as string | undefined;
      const upstream = send(configuration.upstream, {
        method: request.method,
        headers: {
          ...pick(request.headers, REQUEST_HEADERS),
          "content-length": body.length,
          authorization: `Bearer ${configuration.upstreamToken}`,
        },
      });
      let failed = false;
      const fail = (
        status: number,
        body: object,
        headers?: OutgoingHttpHeaders,
      ): void => {
        // Destroying the upstream request below reports a second error.
        if (failed) return;
        failed = true;
        answer(request, response, status, body, headers);
        upstream.destroy();
        resolve();
      };
      const unavailable = (
        status: number,
        reason: FailureReason,
        error?: Error,
      ): void => {
        if (!failed) failures.set(response, requestFailure(reason, error));
        fail(status, rpcError("The MCP server is unavailable"));
      };
      // The token is checked when a request starts. A stream must not outlive
      // it: the client reconnects with a new token, if it still gets one.
      const expiry = setTimeout(
        () => fail(401, { error: "invalid_token" }, challenge("invalid_token")),
        Math.min(
          Math.max(principal.expiresAt * 1_000 - Date.now(), 0) + expiryGraceMs,
          MAXIMUM_TIMER_MS,
        ),
      );
      upstream.setTimeout(upstreamIdleTimeoutMs, () =>
        unavailable(504, "upstream_timeout"),
      );
      upstream.on("error", (error) =>
        unavailable(502, "upstream_failed", error),
      );
      // Closing the response is how MCP clients cancel a request.
      response.on("close", () => {
        clearTimeout(expiry);
        upstream.destroy();
        resolve();
      });
      upstream.on("response", (incoming) => {
        const status = incoming.statusCode ?? 502;
        // The gateway's own credential was refused. Passing this on would send
        // the client into a pointless new sign-in.
        if (status === 401 || status === 403)
          return unavailable(502, "upstream_refused_credential");
        const opened = incoming.headers[SESSION_HEADER];
        if (
          typeof opened === "string" &&
          !sessions.claim(opened, owner, principal.subject)
        )
          return unavailable(503, "session_refused");
        if (
          session !== undefined &&
          (status === 404 || (request.method === "DELETE" && status < 300))
        )
          sessions.forget(session);
        response.writeHead(status, {
          ...pick(incoming.headers, RESPONSE_HEADERS),
          "x-content-type-options": "nosniff",
        });
        response.flushHeaders();
        incoming.on("error", () => response.destroy());
        incoming.on("aborted", () => response.destroy());
        incoming.pipe(response);
      });
      upstream.end(body);
    });

  const handle = async (
    request: IncomingMessage,
    response: ServerResponse,
  ): Promise<void> => {
    const path = (request.url ?? "").split("?", 1)[0];
    if (path === metadataPath || path === WELL_KNOWN) {
      if (request.method === "GET" || request.method === "HEAD")
        answer(request, response, 200, metadata, {
          "cache-control": "public, max-age=300",
        });
      else
        answer(request, response, 405, { error: "method_not_allowed" }, { allow: "GET" });
      return;
    }
    if (path !== endpoint) {
      answer(request, response, 404, { error: "not_found" });
      return;
    }

    const started = performance.now();
    let principal: AccessTokenPrincipal | undefined;
    response.on("close", () => {
      const failure = failures.get(response);
      log({
        event: "mcp.request",
        method: request.method ?? "",
        status: response.headersSent ? response.statusCode : 499,
        durationMs: Math.round(performance.now() - started),
        ...(principal === undefined
          ? {}
          : { subject: principal.subject, clientId: principal.clientId }),
        ...(response.writableFinished ? {} : { aborted: true }),
        ...(failure === undefined ? {} : { failure }),
      });
    });
    principal = await authenticate(request, response);
    if (principal === undefined) return;
    if (!METHODS.has(request.method ?? "")) {
      answer(
        request,
        response,
        405,
        { error: "method_not_allowed" },
        { allow: [...METHODS].join(", ") },
      );
      return;
    }
    if (request.headers["content-encoding"] !== undefined) {
      answer(request, response, 415, { error: "unsupported_content_encoding" });
      return;
    }
    const owner = JSON.stringify([principal.subject, principal.clientId]);
    const releaseClient = clientLimiter.enter(owner);
    const releaseAccount =
      releaseClient && accountLimiter.enter(principal.subject);
    if (releaseClient === undefined || releaseAccount === undefined) {
      releaseClient?.();
      answer(request, response, 429, rpcError("Too many requests"), {
        "retry-after": "10",
      });
      return;
    }
    try {
      const session = request.headers[SESSION_HEADER];
      if (
        session !== undefined &&
        (typeof session !== "string" || !sessions.use(session, owner))
      ) {
        answer(request, response, 404, rpcError("Initialize a new session"));
        return;
      }
      await forward(request, response, await readBody(request), owner, principal);
    } catch (error) {
      if (!(error instanceof BodyTooLarge)) throw error;
      answer(request, response, 413, rpcError("The request is too large"));
    } finally {
      releaseClient();
      releaseAccount();
    }
  };

  const server = createServer((request, response) => {
    handle(request, response).catch((error: unknown) => {
      // A broken upload is the client going away, not a failure in here.
      if (request.errored === null)
        failures.set(response, requestFailure("internal_error", error));
      answer(request, response, 500, { error: "internal_error" });
    });
  });
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  // Longer than cloudflared keeps idle connections, so it never reuses one
  // that is just being closed here.
  server.keepAliveTimeout = 120_000;
  return server;
}
