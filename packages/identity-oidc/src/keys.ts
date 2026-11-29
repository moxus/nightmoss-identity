import { createHash, generateKeyPairSync, type JsonWebKey } from "node:crypto";
import type { JWKS } from "oidc-provider";

const canonicalPublicKey = (jwk: JsonWebKey): string => {
  if (jwk.kty === "EC") {
    return JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  }
  if (jwk.kty === "RSA") {
    return JSON.stringify({ e: jwk.e, kty: jwk.kty, n: jwk.n });
  }
  throw new TypeError(`Unsupported signing key type: ${jwk.kty ?? "unknown"}`);
};

/**
 * Generates an RS256 development key. Production should load JWKS material
 * from the configured signing-key adapter and rotate it deliberately.
 */
export const generateDevelopmentJwks = (): JWKS => {
  const { privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2_048,
    publicExponent: 0x10001,
  });
  const key = privateKey.export({ format: "jwk" });
  return {
    keys: [
      {
        ...key,
        alg: "RS256",
        use: "sig",
        kid: createHash("sha256")
          .update(canonicalPublicKey(key))
          .digest("base64url"),
      },
    ],
  };
};
