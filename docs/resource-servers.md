# Protecting an API

Access tokens for a configured resource are RS256-signed JWTs
(`typ: at+jwt`). An API validates them locally; it never calls the provider per
request.

## What to check

1. Signature against the keys at `<issuer>/jwks` (cache them, refetch on an
   unknown `kid`; keys rotate).
2. `iss` equals the issuer exactly.
3. `aud` equals **your** audience exactly.
4. `exp` is in the future.
5. `scope` (space-separated) contains what the operation needs.

Reject everything else, in particular ID tokens and tokens for another
audience.

| Claim | Content |
| --- | --- |
| `sub` | Account ID. `svc_…` for service accounts. |
| `client_id` | The client that obtained the token. |
| `aud` | The resource's audience. |
| `scope` | Granted scopes. |
| `auth_ver` | Authentication version of a person's account (see below). |
| `jti`, `iat`, `exp` | Token ID and times. |

## Node.js

```ts
import {
  createAccessTokenValidator,
  requireScopes,
} from "@nightmoss-identity/token-validation";

const validator = createAccessTokenValidator({
  issuer: "https://id.example.com",
  audiences: ["orders-api"],
  algorithms: ["RS256"],
  jwks: { uri: "https://id.example.com/jwks" },
});

const principal = await validator.validateBearer(request.headers.authorization);
requireScopes(principal, ["orders:read"]);
```

## Other languages

Any JWT library with JWKS support works. Python with PyJWT:

```python
import jwt

keys = jwt.PyJWKClient("https://id.example.com/jwks")

def verify(token: str) -> dict:
    return jwt.decode(
        token,
        keys.get_signing_key_from_jwt(token).key,
        algorithms=["RS256"],
        issuer="https://id.example.com",
        audience="orders-api",
        options={"require": ["exp", "iat", "sub", "aud", "iss"]},
    )
```

## Revocation

Validation is offline, so a disabled account, a password reset or a revoked
client takes effect at an API when the current access token expires — at most
`IDENTITY_ACCESS_TOKEN_TTL_SECONDS` (default 10 minutes) later. Refresh tokens
and new sign-ins are refused immediately. Lower the lifetime if that window is
too long for an API.

## Authorization stays in the API

The provider answers *who is calling* and *which scopes the client was
granted*. It has no roles or groups. Every person who can sign in can obtain a
token with the scopes a configured client asks for, so an API that is not meant
for every account must check `sub` against its own permissions.
