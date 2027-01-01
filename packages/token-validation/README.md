# `@nightmoss-identity/token-validation`

OAuth resource-server validation for APIs protected by Nightmoss Identity. The package verifies Identity-issued JWT access tokens and returns a provider-neutral `AccessTokenPrincipal`; it makes no application authorization decisions.

```ts
const validator = createAccessTokenValidator({
  issuer: "https://identity.example.com",
  audiences: ["orders-api"],
  algorithms: ["RS256"],
  jwks: {
    uri: "https://identity.example.com/jwks",
    cacheMaxAgeMs: 600_000,
  },
});

const principal = await validator.validateBearer(request.headers.authorization);
requireExactAudience(principal, "orders-api");
requireScopes(principal, ["orders:write"]);
```

`audiences` is an allowlist of exact resource identifiers. Each accepted token must contain a singleton string `aud`; multi-audience access tokens are rejected. Issuer, asymmetric algorithm, signature, time claims, subject, client ID, token ID, OAuth `scope`, and access-token type are checked. The `typ` header must be `at+jwt` or `application/at+jwt` (RFC 9068); a token without it is rejected, as is a non-access `token_use` or an `azp` conflicting with `client_id`.

`authorizationDetails` holds the RFC 9396 `authorization_details` of the token, unchanged. The package only checks that they are typed objects. An API that grants access through them must refuse unknown types and fields, and treat a missing list as no access.

Configure exactly one key source:

- `jwks` creates a production remote JWKS resolver with bounded request timeout, cooldown, and in-memory cache lifetime;
- `keyResolver` injects a JOSE-compatible resolver for tests, pinned offline keys, or a future KMS adapter.

A key source that cannot be reached or answers with something other than a key set raises `KeySourceUnavailableError`, which is not a `TokenValidationError`. Answer it with 503: the token may well be valid. Its `cause` is the failure of the key source, for logs only.

Validation errors expose only a stable category and generic message. They retain neither the compact token nor JOSE diagnostics. `issuedAt` and `expiresAt` remain OAuth NumericDate seconds. The returned principal and scope list are frozen.
