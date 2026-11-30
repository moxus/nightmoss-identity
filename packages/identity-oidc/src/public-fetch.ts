import { lookup as dnsLookup, type LookupAddress } from "node:dns";
import { request } from "node:https";
import { BlockList, isIP, type LookupFunction } from "node:net";

/**
 * Addresses a public client metadata document can never legitimately live
 * on: loopback, private, link-local, carrier-grade NAT, documentation,
 * multicast and reserved ranges.
 */
const blocked = new BlockList();
for (const [network, prefix] of [
  ["0.0.0.0", 8],
  ["10.0.0.0", 8],
  ["100.64.0.0", 10],
  ["127.0.0.0", 8],
  ["169.254.0.0", 16],
  ["172.16.0.0", 12],
  ["192.0.0.0", 24],
  ["192.0.2.0", 24],
  ["192.168.0.0", 16],
  ["198.18.0.0", 15],
  ["198.51.100.0", 24],
  ["203.0.113.0", 24],
  ["224.0.0.0", 3],
] as const)
  blocked.addSubnet(network, prefix, "ipv4");
const blockedV6 = new BlockList();
for (const [network, prefix] of [
  ["::", 96],
  ["::ffff:0:0", 96],
  ["100::", 64],
  ["64:ff9b:1::", 48],
  ["2001::", 32],
  ["2002::", 16],
  ["64:ff9b::", 96],
  ["2001:db8::", 32],
  ["fc00::", 7],
  ["fe80::", 10],
  ["ff00::", 8],
] as const)
  blockedV6.addSubnet(network, prefix, "ipv6");

export const isPublicAddress = (address: string): boolean => {
  const family = isIP(address);
  if (family === 0) return false;
  return family === 4 ? !blocked.check(address, "ipv4") : !blockedV6.check(address, "ipv6");
};

/**
 * Resolves a host name and refuses the connection unless every address is
 * public. Running inside the socket's own lookup means the address that was
 * checked is the address that is connected to (no DNS rebinding window).
 */
const publicLookup: LookupFunction = (hostname, options, callback) => {
  dnsLookup(hostname, { ...options, all: true }, (error, result) => {
    const addresses = result as LookupAddress[] | undefined;
    if (error !== null || addresses === undefined || addresses.length === 0) {
      callback(error ?? new Error("Host did not resolve"), "", 4);
      return;
    }
    if (!addresses.every((entry) => isPublicAddress(entry.address))) {
      callback(new Error("Host resolves to a non-public address"), "", 4);
      return;
    }
    if ((options as { all?: boolean }).all === true)
      (callback as unknown as (e: null, a: LookupAddress[]) => void)(
        null,
        addresses,
      );
    else {
      const first = addresses[0] as LookupAddress;
      callback(null, first.address, first.family);
    }
  });
};

export interface PublicFetchOptions {
  readonly timeoutMs?: number;
  readonly maximumBytes?: number;
}

/**
 * A `fetch` for documents named by untrusted parties (client metadata URLs).
 * HTTPS on the default port only, public addresses only, no redirects, no
 * credentials, bounded time and size.
 */
export const createPublicHttpsFetch = (
  options: PublicFetchOptions = {},
): typeof globalThis.fetch => {
  const timeoutMs = options.timeoutMs ?? 5_000;
  const maximumBytes = options.maximumBytes ?? 256 * 1_024;
  return async (input, init) => {
    const url = new URL(
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : input.url,
    );
    const method = (init?.method ?? "GET").toUpperCase();
    if (method !== "GET") throw new TypeError("Only GET is supported");
    if (
      url.protocol !== "https:" ||
      url.username !== "" ||
      url.password !== "" ||
      (url.port !== "" && url.port !== "443")
    )
      throw new TypeError("Only https URLs on the default port are fetched");
    const host = url.hostname.replace(/^\[|\]$/gu, "");
    // A literal address never goes through the lookup, so check it here.
    if (isIP(host) !== 0 && !isPublicAddress(host))
      throw new TypeError("The address is not public");

    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, name) => {
      if (name !== "cookie" && name !== "authorization" && name !== "host")
        headers[name] = value;
    });

    return new Promise<Response>((resolve, reject) => {
      const outgoing = request(
        url,
        {
          method: "GET",
          headers,
          lookup: publicLookup,
          agent: false,
          timeout: timeoutMs,
          signal: init?.signal ?? undefined,
        },
        (incoming) => {
          const status = incoming.statusCode ?? 502;
          // Redirects are not followed: the target would escape the checks.
          if (status >= 300 && status < 400) {
            incoming.destroy();
            resolve(new Response(null, { status: 502 }));
            return;
          }
          const chunks: Buffer[] = [];
          let size = 0;
          incoming.on("data", (chunk: Buffer) => {
            size += chunk.length;
            if (size > maximumBytes) {
              incoming.destroy();
              resolve(new Response(null, { status: 413 }));
              return;
            }
            chunks.push(chunk);
          });
          incoming.on("error", reject);
          incoming.on("end", () => {
            try {
              const responseHeaders = new Headers();
              for (const [name, value] of Object.entries(incoming.headers))
                if (typeof value === "string") responseHeaders.set(name, value);
              responseHeaders.delete("content-encoding");
              responseHeaders.delete("content-length");
              responseHeaders.delete("transfer-encoding");
              resolve(
                new Response(
                  status === 205 || status === 204 || status === 304 ? null : Buffer.concat(chunks),
                  { status, headers: responseHeaders },
                ),
              );
            } catch (error) {
              reject(error);
            }
          });
        },
      );
      const deadline = setTimeout(
        () => outgoing.destroy(new Error("Timed out")),
        timeoutMs,
      );
      outgoing.on("close", () => clearTimeout(deadline));
      outgoing.on("timeout", () => outgoing.destroy(new Error("Timed out")));
      outgoing.on("error", reject);
      outgoing.end();
    });
  };
};
