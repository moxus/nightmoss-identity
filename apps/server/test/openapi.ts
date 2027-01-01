import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { RouteOptions } from "fastify";
import { buildServer } from "../src/app.js";
import { loadConfig } from "../src/config.js";
import { environmentFor } from "./support.js";

type Schema = Record<string, unknown>;
interface Described {
  readonly summary?: string;
  readonly body?: Schema;
  readonly responses?: Record<string, Schema | null>;
  readonly security?: readonly Record<string, readonly string[]>[];
}
interface Route { readonly method: string; readonly path: string; readonly schema: Schema }

export const descriptionFile = fileURLToPath(new URL("../../../../docs/openapi.json", import.meta.url));

const object = (properties: Schema, required: readonly string[] = Object.keys(properties)): Schema =>
  ({ type: "object", properties, required, additionalProperties: false });
const strings: Schema = { type: "array", items: { type: "string" } };
const instant: Schema = { type: "string", format: "date-time" };
const source: Schema = { enum: ["managed", "builtin", "self-registered"] };
const version: Schema = { type: "integer", minimum: 0 };
const scope: Schema = { type: "string", pattern: "^[\\x21\\x23-\\x5B\\x5D-\\x7E]{1,128}$" };
const scopes: Schema = { type: "array", items: scope };

const authorizationDetails = (type: unknown): Schema => ({
  ...object({
    type: { type: "string", minLength: 1, maxLength: 2048 },
    optionsUrl: { type: "string", format: "uri", maxLength: 2048 },
  }),
  type,
});

const resourceFields: Schema = {
  resource: { type: "string", format: "uri" },
  audience: { type: "string", minLength: 1 },
  scopes: { ...scopes, minItems: 1 },
  serviceAccountScopes: scopes,
  dynamicClientScopes: scopes,
  authorizationDetails: authorizationDetails(["object", "null"]),
};
const applicationFields: Schema = {
  name: { type: "string", minLength: 1 },
  applicationType: { enum: ["web", "native"] },
  redirectUris: { type: "array", minItems: 1, items: { type: "string", format: "uri" } },
  postLogoutRedirectUris: { type: "array", items: { type: "string", format: "uri" } },
  secretHash: { type: ["string", "null"], pattern: "^sha256:[A-Za-z0-9_-]{43}$" },
};
const resource = object({
  name: { type: "string" }, resource: { type: "string" }, audience: { type: "string" },
  scopes: strings, serviceAccountScopes: strings, dynamicClientScopes: strings,
  authorizationDetails: authorizationDetails("object"), source, version,
}, ["name", "resource", "audience", "scopes", "serviceAccountScopes", "dynamicClientScopes", "source"]);
const application = object({
  clientId: { type: "string" }, name: { type: "string" }, applicationType: { enum: ["web", "native"] },
  redirectUris: strings, postLogoutRedirectUris: strings, confidential: { type: "boolean" }, source, version,
}, ["clientId", "name", "redirectUris", "postLogoutRedirectUris", "confidential", "source"]);
const items = (schema: Schema): Schema => object({ items: { type: "array", items: schema } });
const patch = (fields: Schema): Schema => ({ ...object({ version, ...fields }, []), minProperties: 1 });
const mode: Schema = { enum: ["assigned", "all-people"] };

/**
 * What the route schemas do not say: handlers that check their body by hand,
 * responses without a schema, and routes that need no administrator.
 */
const supplements: Readonly<Record<string, Described>> = {
  "GET /v1/resources": { responses: { 200: items(resource) } },
  "POST /v1/resources": {
    body: object({ name: { type: "string", pattern: "^[a-z][a-z0-9-]{0,62}$" }, ...resourceFields }, ["name", "resource", "scopes"]),
    responses: { 201: resource },
  },
  "PATCH /v1/resources/{id}": { body: patch(resourceFields), responses: { 200: resource } },
  "GET /v1/applications": { responses: { 200: items(application) } },
  "POST /v1/applications": {
    body: object({ clientId: { type: "string", pattern: "^(?!svc_)[A-Za-z0-9][A-Za-z0-9._-]{2,99}$" }, ...applicationFields }, ["clientId", "redirectUris"]),
    responses: { 201: application },
  },
  "PATCH /v1/applications/{id}": { body: patch(applicationFields), responses: { 200: application } },
  "GET /v1/resources/{name}/access": { responses: { 200: object({ mode, userIds: strings }) } },
  "PUT /v1/resources/{name}/access": { responses: { 200: object({ mode }) } },
  "PUT /v1/resources/{name}/access/{id}": { responses: { 200: object({ assigned: { type: "boolean" } }) } },
  "DELETE /v1/resources/{name}/access/{id}": { responses: { 200: object({ assigned: { type: "boolean" } }) } },
  "GET /v1/users/{id}/resource-access": {
    responses: { 200: items(object({ name: { type: "string" }, mode: { enum: ["assigned", "all-people", "administrator"] }, assigned: { type: "boolean" } })) },
  },
  "GET /v1/users/{id}/connections": {
    responses: {
      200: items(object({
        id: { type: "string" }, clientId: { type: "string" }, clientName: { type: "string" },
        resources: {
          type: "array",
          items: object({
            name: { type: "string" }, resource: { type: "string" }, scopes: strings,
            authorizationDetails: {
              type: "array",
              items: object({ type: { type: "string" }, identifier: { type: "string" }, actions: strings }),
            },
          }, ["resource", "scopes", "authorizationDetails"]),
        },
        createdAt: instant, lastUsedAt: instant, expiresAt: instant, endsAt: instant,
      })),
    },
  },
  "DELETE /v1/users/{id}/connections/{connectionId}": { responses: { 204: null } },
  "GET /v1/users/{userId}/administrator": { responses: { 200: object({ administrator: { type: "boolean" } }) } },
  "PUT /v1/users/{userId}/administrator": { responses: { 204: null } },
  "DELETE /v1/users/{userId}/administrator": { responses: { 204: null } },
  "GET /v1/application-branding": {
    responses: { 200: object({ accentColor: { type: "string" }, logoPngBase64: { type: "string" } }, []) },
  },
  "PUT /v1/application-branding": { responses: { 204: null } },
  "DELETE /v1/application-branding": { responses: { 204: null } },
  "POST /v1/credentials/redeem": { security: [] },
  "POST /v1/bootstrap": {
    security: [{ bootstrapToken: [] }],
    body: object({ login: { type: "string" }, displayName: { type: "string" }, password: { type: "string" } }),
    responses: { 201: object({ principal: { type: "object", additionalProperties: true } }), 409: { $ref: "#/components/schemas/SimpleError" } },
  },
};

/** Every `/v1` route the server registers, with OpenAPI-style parameters. */
export const managementRoutes = async (): Promise<Route[]> => {
  const directory = await mkdtemp(join(tmpdir(), "nightmoss-identity-openapi-"));
  const routes: Route[] = [];
  try {
    const server = await buildServer(loadConfig(environmentFor(directory, "https://id.example.test")), {
      logger: false,
      onRoute: (route: RouteOptions) => {
        if (!route.url.startsWith("/v1/")) return;
        for (const method of [route.method].flat())
          if (method !== "HEAD")
            routes.push({ method, path: route.url.replace(/:(\w+)/gu, "{$1}"), schema: (route.schema ?? {}) as Schema });
      },
    });
    await server.app.ready();
    await server.close();
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
  return routes.sort((a, b) => `${a.path} ${a.method}`.localeCompare(`${b.path} ${b.method}`));
};

const parameters = (schema: unknown, location: "path" | "query" | "header", declared: readonly string[] = []) => {
  const { properties = {}, required = [] } = (schema ?? {}) as { properties?: Schema; required?: string[] };
  return [...new Set([...declared, ...Object.keys(properties)])].map((name) => ({
    name,
    in: location,
    required: location === "path" || required.includes(name),
    schema: properties[name] ?? { type: "string", minLength: 1 },
  }));
};

export const describe = (routes: readonly Route[]) => {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const { method, path, schema } of routes) {
    const extra = supplements[`${method} ${path}`] ?? {};
    const body = extra.body ?? (schema.body as Schema | undefined);
    const responses: Record<string, unknown> = {};
    const declared = { ...(schema.response as Record<string, Schema> | undefined), ...extra.responses };
    for (const [status, content] of Object.entries(declared)) {
      const error = Number(status) >= 400;
      responses[status] = {
        description: error ? "Error" : "Success",
        ...(content === null || content.type === "null" ? {} : {
          content: { [error && content.$ref === undefined ? "application/problem+json" : "application/json"]: {
            schema: error && content.$ref === undefined ? { $ref: "#/components/schemas/Problem" } : content,
          } },
        }),
      };
    }
    for (const status of ["400", "401", "403", "404", "409", "413", "415", "429"])
      responses[status] ??= {
        description: "Error",
        content: { "application/problem+json": { schema: { $ref: "#/components/schemas/Problem" } } },
      };
    // Answered by the router, before the problem format applies.
    responses["414"] = { description: "Path parameter too long" };
    // An internal error is never part of the contract, so a scan reports it.
    delete responses["500"];
    if (path === "/v1/bootstrap")
      for (const status of ["400", "403"])
        responses[status] = { description: "Error", content: {
          "application/json": { schema: { $ref: "#/components/schemas/SimpleError" } },
          "application/problem+json": { schema: { $ref: "#/components/schemas/Problem" } },
        } };
    paths[path] ??= {};
    paths[path][method.toLowerCase()] = {
      parameters: [
        ...parameters(schema.params, "path", [...path.matchAll(/\{(\w+)\}/gu)].map((match) => match[1] as string)),
        ...parameters(schema.querystring, "query"),
        ...parameters(schema.headers, "header"),
      ],
      ...(body === undefined ? {} : { requestBody: { required: true, content: { "application/json": { schema: body } } } }),
      responses,
      ...(extra.security === undefined ? {} : { security: extra.security }),
    };
  }
  return {
    openapi: "3.1.0",
    info: { title: "Nightmoss Identity Management API", version: "1" },
    security: [{ accessToken: [] }],
    paths,
    components: {
      securitySchemes: {
        accessToken: { type: "http", scheme: "bearer" },
        bootstrapToken: { type: "apiKey", in: "header", name: "X-Identity-Bootstrap-Token" },
      },
      schemas: {
        Problem: { type: "object", required: ["type", "title", "status", "code", "detail", "instance"], properties: {
          type: { type: "string" }, title: { type: "string" }, status: { type: "integer" }, code: { type: "string" }, detail: { type: "string" },
          instance: { type: "string" }, requestId: { type: "string" }, traceId: { type: "string" }, details: { type: "object", additionalProperties: true },
        } },
        SimpleError: object({ error: { type: "string" }, message: { type: "string" } }),
      },
    },
  };
};

export const unusedSupplements = (routes: readonly Route[]): string[] => {
  const known = new Set(routes.map(({ method, path }) => `${method} ${path}`));
  return Object.keys(supplements).filter((name) => !known.has(name));
};

export const render = (routes: readonly Route[]): string => `${JSON.stringify(describe(routes), null, 2)}\n`;
export const committed = (): Promise<string> => readFile(descriptionFile, "utf8");

if (process.argv[1] !== undefined && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const routes = await managementRoutes();
  if (process.argv[2] === "--routes") for (const { method, path } of routes) console.log(`${method} ${path}`);
  else await writeFile(descriptionFile, render(routes));
}
