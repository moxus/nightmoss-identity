export interface User {
  id: string;
  login: string;
  displayName: string;
  status: "pending-setup" | "active" | "disabled";
  kind: "human" | "service";
  version: number;
}

export interface Session {
  user: { id: string; displayName: string };
  csrfToken: string;
}

export interface Page<T> {
  items: T[];
  nextCursor?: string;
}

export interface AuditEvent {
  id: string;
  type: string;
  actorId?: string;
  subjectId?: string;
  occurredAt: string;
  data: Record<string, unknown>;
}

export interface IssuedCredential {
  user: User;
  credential: string;
  purpose: "setup" | "recovery";
  expiresAt: string;
}

export interface Client {
  clientId: string;
  clientName: string;
  resource: string;
  scopes: string[];
}

export interface IssuedClient {
  clientId: string;
  clientSecret: string;
  resource: string;
  scopes: string[];
}

export interface RequestOptions {
  method?: "POST" | "PATCH" | "PUT" | "DELETE";
  body?: object;
  version?: number;
}

export type AdminRequest = <T>(path: string, options?: RequestOptions) => Promise<T>;

export class RequestError extends Error {
  readonly status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

const REQUEST_TIMEOUT_MS = 30_000;

export async function request<T>(path: string, options?: RequestOptions, csrfToken?: string): Promise<T> {
  try {
    return await send<T>(path, options, csrfToken);
  } catch (error) {
    if (!(error instanceof DOMException && error.name === "TimeoutError")) throw error;
    throw new Error("The server did not answer in time." +
      (options?.method ? " The change may still have been made. Reload and check before you repeat it." : ""));
  }
}

async function send<T>(path: string, options?: RequestOptions, csrfToken?: string): Promise<T> {
  const headers = new Headers({ Accept: "application/json" });
  if (options?.body !== undefined) headers.set("Content-Type", "application/json");
  if (options?.version !== undefined) headers.set("If-Match", `"${options.version}"`);
  if (options?.method && csrfToken) headers.set("X-CSRF-Token", csrfToken);
  const response = await fetch(path, {
    credentials: "same-origin",
    cache: "no-store",
    signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS),
    headers,
    ...(options?.method ? { method: options.method } : {}),
    ...(options?.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
  if (!response.ok) {
    const problem = await response.json().catch(() => undefined);
    const detail = typeof problem?.detail === "string" ? problem.detail : undefined;
    const fallback = detail ? `${detail.charAt(0).toUpperCase()}${detail.slice(1)}` : `Request failed (HTTP ${response.status}).`;
    const message = response.status === 409 || response.status === 412
      ? `${fallback} Refresh the list before retrying if another administrator changed this record.`
      : fallback;
    throw new RequestError(response.status, message);
  }
  return response.status === 204 ? undefined as T : response.json() as Promise<T>;
}

export const segment = encodeURIComponent;
export const formatDate = (value: string): string =>
  new Intl.DateTimeFormat(undefined, {
    year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", timeZoneName: "short",
  }).format(new Date(value));
export const errorMessage = (error: unknown): string =>
  error instanceof Error ? error.message : "The request could not be completed.";

export async function allPages<T>(api: AdminRequest, path: string): Promise<T[]> {
  const items: T[] = [];
  let after: string | undefined;
  do {
    const params = new URLSearchParams({ limit: "200" });
    if (after) params.set("after", after);
    const page = await api<Page<T>>(`${path}?${params}`);
    items.push(...page.items);
    after = page.nextCursor;
  } while (after);
  return items;
}

export interface Resource {
  name: string;
  resource: string;
  audience: string;
  scopes: string[];
  serviceAccountScopes: string[];
  dynamicClientScopes: string[];
  authorizationDetails?: { type: string; optionsUrl: string };
  source: "managed" | "builtin";
  version?: number;
}

/** One sign-in of an application that can still renew its tokens. */
export interface Connection {
  id: string;
  clientId: string;
  clientName: string;
  resources: {
    name?: string;
    resource: string;
    scopes: string[];
    authorizationDetails: { type: string; identifier: string; actions: string[] }[];
  }[];
  createdAt: string;
  lastUsedAt: string;
  expiresAt: string;
  endsAt: string;
}

export interface Application {
  clientId: string;
  name: string;
  applicationType: "web" | "native";
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  confidential: boolean;
  source: Resource["source"] | "self-registered";
  version?: number;
}

export interface Branding {
  accentColor?: string;
  logoPngBase64?: string;
}

export const sourceLabel = {
  managed: "Managed",
  builtin: "Built in",
  "self-registered": "Self-registered",
};

export const statusLabel = {
  active: "Active",
  "pending-setup": "Pending setup",
  disabled: "Disabled",
};
