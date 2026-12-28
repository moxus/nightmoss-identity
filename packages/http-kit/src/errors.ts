import type { FastifyError, FastifyInstance } from "fastify";
import { ResponseSchemaValidationError } from "./json-schema-2020.js";

export type ApiErrorCode =
  | "bad_request"
  | "unauthorized"
  | "forbidden"
  | "not_found"
  | "not_acceptable"
  | "unsupported_media_type"
  | "headers_too_large"
  | "payload_too_large"
  | "already_exists"
  | "conflict"
  | "rate_limited"
  | "unavailable";

export class ApiHttpError extends Error {
  public constructor(
    public readonly code: ApiErrorCode,
    message: string,
    public readonly statusCode: number,
    public readonly details?: Readonly<Record<string, unknown>>,
  ) {
    super(message);
    this.name = "ApiHttpError";
  }
}

interface CodedError extends Error {
  readonly code?: string;
  readonly statusCode?: number;
  readonly validation?: unknown;
}

const statusByCode: Readonly<Record<string, number>> = {
  already_exists: 409,
  bad_request: 400,
  conflict: 409,
  bootstrap_unavailable: 409,
  final_administrator: 409,
  forbidden: 403,
  invalid_bootstrap_token: 403,
  invalid_cursor: 400,
  invalid_credentials: 401,
  invalid_input: 400,
  invalid_session: 401,
  not_found: 404,
  not_acceptable: 406,
  unsupported_media_type: 415,
  headers_too_large: 431,
  payload_too_large: 413,
  rate_limited: 429,
  unauthorized: 401,
  unavailable: 503,
  validation_failed: 400,
  weak_password: 400,
};

const publicCode = (error: CodedError, statusCode: number): string => {
  if (statusByCode[error.code ?? ""] === statusCode) return error.code as string;
  if (statusCode === 400) return "bad_request";
  if (statusCode === 401) return "unauthorized";
  if (statusCode === 403) return "forbidden";
  if (statusCode === 404) return "not_found";
  if (statusCode === 413) return "payload_too_large";
  if (statusCode === 415) return "unsupported_media_type";
  if (statusCode === 409) return "conflict";
  if (statusCode === 429) return "rate_limited";
  if (statusCode === 503) return "unavailable";
  return "internal_error";
};

const validationKeywords = new Set([
  "required", "type", "additionalProperties", "enum", "const", "format",
  "pattern", "minLength", "maxLength", "minimum", "maximum", "minItems",
  "maxItems", "uniqueItems", "oneOf", "anyOf", "allOf",
]);

function publicDetails(error: CodedError): Record<string, unknown> {
  const details: Record<string, unknown> = {};
  if (error.code === "FST_ERR_VALIDATION" && Array.isArray(error.validation)) {
    details.validation = error.validation.slice(0, 32).flatMap(issue => {
      if (!issue || !validationKeywords.has(issue.keyword)) return [];
      // AJV obtains missingProperty from the route schema. Other params can
      // contain property names or values supplied in the request.
      const property = issue.params?.missingProperty;
      return [{
        keyword: issue.keyword,
        ...(issue.keyword === "required" && typeof property === "string" && /^[a-zA-Z][a-zA-Z0-9_-]{0,63}$/u.test(property)
          ? { params: { missingProperty: property } } : {}),
      }];
    });
  }
  return details;
}

export function httpProblem(
  status: number,
  code: string,
  instance: string,
  requestId: string,
  detail = code.replaceAll("_", " "),
) {
  return {
    type: `urn:nightmoss:identity:error:${code}`,
    title: status === 500 ? "Internal Server Error" : code.replaceAll("_", " "),
    status, code, detail, instance, requestId, traceId: requestId,
  };
}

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

export function installErrorHandler(app: FastifyInstance): void {
  app.setNotFoundHandler(() => { throw new ApiHttpError("not_found", "Route not found", 404); });
  app.setErrorHandler((rawError: FastifyError | Error, request, reply) => {
    const error = rawError as CodedError;
    const requestedStatus = error instanceof ApiHttpError
      ? error.statusCode
      : error.validation !== undefined
        ? 400
        : error.code?.startsWith("FST_ERR_") && error.statusCode !== undefined
          ? error.statusCode
          : statusByCode[error.code ?? ""];
    const statusCode = requestedStatus !== undefined && requestedStatus >= 400 && requestedStatus < 500
      ? requestedStatus
      : requestedStatus === 503
        ? 503
        : 500;
    const isInternal = statusCode === 500 || error instanceof ResponseSchemaValidationError;
    const responseStatus = isInternal ? 500 : statusCode;
    // The response hides the cause, so the log is the only place to find it.
    if (isInternal) request.log.error(errorLogFields(rawError), "Request failed");
    const code = isInternal ? "internal_error" : publicCode(error, statusCode);
    const details = isInternal ? {} : publicDetails(error);
    const title = isInternal ? "Internal Server Error" : code.replaceAll("_", " ");
    const detail = isInternal ? "Internal server error"
      : title;
    reply.type("application/problem+json").code(responseStatus).send({
      ...httpProblem(responseStatus, code, request.routeOptions.url ?? "/", request.id, detail),
      ...(Object.keys(details).length > 0 ? { details } : {}),
    });
  });
}
