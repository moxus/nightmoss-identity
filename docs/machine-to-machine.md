# Machine-to-machine access

A job, service or script authenticates with the OAuth 2 client credentials
grant and receives a short-lived access token for one API.

## Model

- A **service account** is a non-human identity. It cannot sign in
  interactively and its ID starts with `svc_`.
- A service account has one or more **clients**. Each client is bound to one
  [resource](resource-servers.md) and an explicit list of scopes, and has its own secret.
  Use one client per deployment or consumer so they can be revoked separately.
- Only scopes listed in the resource's `serviceAccountScopes` can be assigned.

## Setup

With `idctl`; the console and the
[Management API](administration.md#management-api) do the same:

```sh
# Only if the API is not registered yet
idctl resource add --name orders --url https://orders.example.com/api \
  --scopes orders:read,orders:write --as you@example.com

idctl service-account add --name "Nightly importer" --as you@example.com
# → { "id": "svc_…" }

idctl client add --service-account svc_… --name importer \
  --resource orders --scopes orders:read,orders:write --as you@example.com
# → { "clientId": "svc_client_…", "clientSecret": "…" }
```

The secret is shown once. Only its SHA-256 digest is stored.

## Getting a token

```sh
curl -u "$CLIENT_ID:$CLIENT_SECRET" https://id.example.com/token \
  -d grant_type=client_credentials \
  -d resource=https://orders.example.com/api \
  -d scope=orders:read
```

```json
{ "access_token": "eyJ…", "token_type": "Bearer", "expires_in": 600, "scope": "orders:read" }
```

- `resource` is required and must be the client's resource, by its current or an
  [earlier URL](resource-servers.md#registering-the-api).
- `scope` may be any subset of the client's scopes; asking for more fails.
- There is no refresh token. Request a new token when the old one expires.
- The token's `sub` is the service account, `client_id` the client, `aud` the
  resource's audience.

The client authenticates with HTTP Basic (`client_secret_basic`).

## Rotation, revocation and disabling

```sh
idctl client rotate --client svc_client_… --as you@example.com   # new secret, old one stops working
idctl client revoke --client svc_client_… --as you@example.com   # permanent
idctl service-account disable --service-account svc_… --as you@example.com   # pause all its clients
idctl service-account enable  --service-account svc_… --as you@example.com
```

A disabled service account gets no new tokens. Its clients and their secrets
are kept and work again once the account is enabled.

Tokens that were already issued stay valid until they expire (10 minutes by
default); see [Security model](security.md).
