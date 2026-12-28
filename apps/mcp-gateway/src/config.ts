import { readFileSync } from "node:fs";

export interface GatewayConfiguration {
  readonly host: string;
  readonly port: number;
  /** Public URL of the protected MCP endpoint; also the RFC 8707 resource. */
  readonly resource: URL;
  readonly resourceName: string;
  readonly audience: string;
  readonly issuer: string;
  readonly scopes: readonly string[];
  readonly upstream: URL;
  readonly upstreamToken: string;
  readonly requestsPerMinute: number;
}

type Environment = Readonly<Record<string, string | undefined>>;

function required(environment: Environment, name: string): string {
  const value = environment[name]?.trim();
  if (value === undefined || value === "") throw new Error(`${name} is required`);
  return value;
}

function url(value: string, name: string, protocols: readonly string[]): URL {
  const parsed = URL.canParse(value) ? new URL(value) : undefined;
  if (
    parsed === undefined ||
    !protocols.includes(parsed.protocol) ||
    parsed.username !== "" ||
    parsed.password !== "" ||
    parsed.search !== "" ||
    parsed.hash !== ""
  )
    throw new Error(
      `${name} must be an absolute URL (${protocols.join(" or ")}) without credentials, query or fragment`,
    );
  return parsed;
}

function integer(
  environment: Environment,
  name: string,
  fallback: number,
  maximum: number,
): number {
  const text = environment[name]?.trim();
  if (text === undefined || text === "") return fallback;
  const value = Number(text);
  if (!Number.isSafeInteger(value) || value < 1 || value > maximum)
    throw new Error(`${name} must be an integer from 1 to ${maximum}`);
  return value;
}

export function loadConfiguration(
  environment: Environment,
  readFile: (path: string) => string = (path) => readFileSync(path, "utf8"),
): GatewayConfiguration {
  const resourceText = required(environment, "MCP_GATEWAY_RESOURCE");
  const resource = url(resourceText, "MCP_GATEWAY_RESOURCE", ["https:"]);
  if (resource.pathname === "/" || resource.href !== resourceText)
    throw new Error(
      "MCP_GATEWAY_RESOURCE must be a normalized URL with a path, such as https://tool.example.com/mcp",
    );
  const issuer = required(environment, "MCP_GATEWAY_ISSUER");
  url(issuer, "MCP_GATEWAY_ISSUER", ["https:"]);
  if (issuer.endsWith("/"))
    throw new Error("MCP_GATEWAY_ISSUER must not end with a slash");
  const scopes = required(environment, "MCP_GATEWAY_SCOPES").split(/[\s,]+/u);
  if (scopes.some((scope) => !/^[\x21\x23-\x5b\x5d-\x7e]+$/u.test(scope)))
    throw new Error("MCP_GATEWAY_SCOPES must contain OAuth scope names");
  const upstreamToken = readFile(
    required(environment, "MCP_GATEWAY_UPSTREAM_TOKEN_FILE"),
  ).trim();
  if (!/^[\x21-\x7e]+$/u.test(upstreamToken))
    throw new Error("The upstream token file must contain one printable token");
  return {
    host: environment["MCP_GATEWAY_HOST"]?.trim() || "127.0.0.1",
    port: integer(environment, "MCP_GATEWAY_PORT", 8080, 65_535),
    resource,
    resourceName:
      environment["MCP_GATEWAY_RESOURCE_NAME"]?.trim() || resource.host,
    audience: environment["MCP_GATEWAY_AUDIENCE"]?.trim() || resourceText,
    issuer,
    scopes,
    upstream: url(
      required(environment, "MCP_GATEWAY_UPSTREAM_URL"),
      "MCP_GATEWAY_UPSTREAM_URL",
      ["http:", "https:"],
    ),
    upstreamToken,
    requestsPerMinute: integer(
      environment,
      "MCP_GATEWAY_REQUESTS_PER_MINUTE",
      300,
      100_000,
    ),
  };
}
