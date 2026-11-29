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

## Who can access a resource

In **People → person → Resource access**, grant or remove a person's assignment.
In **Resources → resource → People with access**, choose **Assigned people only**
or **All people** and manage the same assignments. You can prepare the assignment
list before changing an open resource to assigned-only. Service accounts keep
their existing client and scope bindings. The built-in management API checks the
person's Identity administrator role separately.

New resources default to assigned-only. At upgrade the configured resources present
at first startup and the existing managed resources of a running installation retain
all-person access. Keep the existing configuration for that first startup. Use stable
resource names when editing an endpoint. Assignments are stored under the resource name
and the person's immutable account ID.

The management API exposes `GET /v1/users/:id/resource-access`,
`GET|PUT /v1/resources/:name/access` (PUT body `{"mode":"assigned"}` or
`{"mode":"all-people"}`), and `PUT|DELETE /v1/resources/:name/access/:id`.
An active Identity administrator can perform the equivalent CLI operations:

```sh
idctl user grant --as OWNER --login PERSON --resource library
idctl user access --as OWNER --login PERSON
idctl resource access --as OWNER --resource library --mode assigned
idctl user revoke --as OWNER --login PERSON --resource library
```

Identity checks the assignment before consent, when redeeming an authorization
code, and when refreshing. Once an account loses access, its issued access tokens
can still be used until expiry (10 minutes by default). OAuth scopes limit what
the client may request on the person's behalf. Each API checks the token's
audience and scopes and enforces its own rules for ownership and sharing.
