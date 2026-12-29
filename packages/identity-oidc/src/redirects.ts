/** Private-use schemes accepted without a reverse-domain name. */
export const DEFAULT_NATIVE_REDIRECT_SCHEMES: readonly string[] = [
  "cursor",
  "vscode",
];

const LOOPBACK_HOSTS = new Set(["localhost", "127.0.0.1", "[::1]"]);

/** Never private-use schemes, even when an operator lists them. */
const RESERVED_SCHEMES = new Set([
  "http",
  "https",
  "data",
  "javascript",
  "vbscript",
  "file",
  "about",
  "blob",
  "ftp",
]);

/**
 * The redirect rule for every client, whoever registered it. oidc-provider
 * refuses clients that break the rules of their application type, so accepting
 * more here would only store clients that can never sign anyone in. Pass
 * `undefined` as type when the provider has already checked it.
 */
export const permitsRedirect = (
  url: URL,
  applicationType: "native" | "web" | undefined,
  nativeSchemes: ReadonlySet<string>,
): boolean => {
  const scheme = url.protocol.slice(0, -1);
  const loopback = LOOPBACK_HOSTS.has(url.hostname);
  if (scheme === "https") return applicationType !== "native" || !loopback;
  if (applicationType === "web") return false;
  if (scheme === "http") return loopback;
  return (
    !RESERVED_SCHEMES.has(scheme) &&
    // A private-use scheme hands the authorization code to whichever local
    // application claimed it. Reverse-domain names (RFC 8252 section 7.1)
    // are owned by their domain; anything else must be explicitly allowed.
    (scheme.includes(".") || nativeSchemes.has(scheme)) &&
    (url.hostname.length > 0 || url.pathname.startsWith("/"))
  );
};
