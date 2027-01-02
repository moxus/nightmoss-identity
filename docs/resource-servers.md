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
| `authorizationDetails` | `--authorization-details-type`, `--authorization-options-url` | Lets people [select what each connection may access](#selection-per-connection). `null` or `--no-authorization-details` turns it off. |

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
| `authorization_details` | What this connection may access, only with [selection per connection](#selection-per-connection). |
| `grant_id` | The connection the token belongs to, present together with `authorization_details`. Tells connections of one client apart; grants nothing by itself. |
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

## Selection per connection

Scopes say what a client may do everywhere. With authorization details
([RFC 9396](https://www.rfc-editor.org/rfc/rfc9396)) a person also selects
*where*: which folders, projects or accounts one connection may reach. Two
connections of the same application can have different selections, even in the
same browser.

Give the resource a details type and an options URL:

```sh
idctl resource update --as you@example.com --name notes \
  --authorization-details-type https://notes.example.com/authorization/folder \
  --authorization-options-url https://notes.example.com/authorization-options/v1
```

The type is an identifier the API defines, usually a URL below its own domain.
Clients do not need to know it: the consent page shows one checkbox per entry,
and nothing is checked in advance.

### The options URL

While the consent page is shown and when it is submitted, the provider calls the
options URL with `GET` and a bearer token that names the person. The API answers
with the entries that person can share:

```json
[
  { "identifier": "f-17", "name": "Travel", "actions": ["read", "write"] },
  { "identifier": "f-42", "name": "Recipes", "actions": ["read"] }
]
```

- `identifier` never changes and ends up in the token. `name` is only shown.
- `actions` are levels in ascending order; each one includes those before it.
  The person chooses the highest level per entry. If the resource has a scope
  ending in `:<action>`, for example `notes:write`, that level and the ones above
  it are offered only to a client that requested the scope.
- Answer `403` for a person the API does not know and `[]` for one who has
  nothing to share. Redirects are not followed; the answer must arrive within 5
  seconds and have at most 500 entries and 256 KiB.

Validate that bearer token like any other access token with these values, and
accept it at no other URL:

| Claim | Content |
| --- | --- |
| `aud` | The options URL |
| `client_id` | The issuer |
| `scope` | `authorization-options:read` |
| `exp` | At most 60 seconds after `iat` |

If the API does not answer, no connection can be created, and the person is asked
to try again. Existing connections keep working.

### The access token

```json
"authorization_details": [{
  "type": "https://notes.example.com/authorization/folder",
  "locations": ["https://notes.example.com/mcp"],
  "identifier": "f-17",
  "actions": ["read", "write"]
}],
"grant_id": "…"
```

The API must

1. reject the token if `authorization_details` is missing, empty, or contains an
   unknown type, location, field or action;
2. allow only what the details **and** the person's current rights in the API
   permit. The selection never adds rights, and a right taken away in the API ends
   at once;
3. apply this to everything, including search results, lists, counts and direct
   identifiers.

`@nightmoss-identity/token-validation` returns the details as
`principal.authorizationDetails`.

A client may send `authorization_details` itself. The consent page then offers only
those entries. In a token request the parameter narrows the selection for
that one token; asking for more fails with `invalid_authorization_details`. A
refused refresh request can be corrected and repeated. An authorization code is
used up by the attempt, so the sign-in has to start again.

### Changing it later

A connection keeps its selection until it ends; to change it, connect again.
Turning the selection on or off, or changing the type or the resource URL, ends
the existing connections to this resource at their next refresh: a stored
selection never applies to something else, and a limited connection never
becomes an unlimited one. Machine clients get no tokens for such a
resource.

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
