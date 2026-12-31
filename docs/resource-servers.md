# Protecting an API

Access tokens for a registered resource are RS256-signed JWTs
(`typ: at+jwt`). An API validates them locally; it never calls the provider per
request.

## Registering the API

Register it as a resource in the console (Resources), with `idctl` or with
`POST <issuer>/v1/resources`. It takes effect at once.

```sh
idctl resource add --as you@example.com \
  --name orders --url https://orders.example.com/api --audience orders-api \
  --scopes orders:read,orders:write,orders:admin \
  --service-account-scopes orders:read,orders:write
```

| API field | `idctl` option | Meaning |
| --- | --- | --- |
| `name` | `--name` | Short name: lower-case letters, digits and dashes. Cannot be changed later. |
| `resource` | `--url` | The exact value clients send as the `resource` parameter. An absolute URL. |
| `audience` | `--audience` | The `aud` claim of the issued tokens. Defaults to `resource`. |
| `scopes` | `--scopes` | Every scope the API understands. `openid`, `profile`, `email` and `offline_access` are reserved. |
| `serviceAccountScopes` | `--service-account-scopes` | Scopes that may be given to machine clients. Defaults to all scopes; an empty list forbids machine access. |
| `dynamicClientScopes` | `--dynamic-client-scopes` | Scopes self-registered clients may receive. Defaults to none. |

Change it with `idctl resource update` or `PATCH /v1/resources/{name}`. A list
you pass replaces the whole list.

A token is always issued for exactly one resource and carries that resource's
audience, so a token for one API is useless at another. The provider's own
Management API is a built-in resource (`<issuer>/v1`, audience
`identity-management`).

The resource URL can be changed later. Earlier URLs stay bound to the resource:
clients, refresh tokens and service-account credentials that still name one keep
working, with the resource's current audience, scopes and access rules. No other
resource can take over an earlier URL.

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
person's Identity administrator role instead. Active administrators therefore see
`identity-management` in their list as a read-only entry (`"mode":"administrator"` in
the API). The role gives no access to other resources.

New resources default to assigned-only: **nobody can use a new resource until you
assign people or open it to everyone.** Resources that existed before per-person access
was introduced keep all-person access after the upgrade. Assignments are stored under the
resource name and the person's immutable account ID.

The management API exposes `GET /v1/users/{id}/resource-access`,
`GET|PUT /v1/resources/{name}/access` (PUT body `{"mode":"assigned"}` or
`{"mode":"all-people"}`), and `PUT|DELETE /v1/resources/{name}/access/{id}`.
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
