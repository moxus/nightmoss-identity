# Sign-in for applications

Any OpenID Connect relying party works. Point it at the discovery document:

```
<issuer>/.well-known/openid-configuration
```

## Registering an application

Use whichever fits; all three write the same record, and it takes effect at
once:

- **Console:** `<issuer>/admin/` → Applications.
- **`idctl`:** `application add`, see below.
- **Management API:** `POST <issuer>/v1/applications`, see
  [Administration](administration.md#management-api).

```sh
# Server-side application with a client secret (printed exactly once)
idctl application add --as you@example.com \
  --client-id wiki --name "Team wiki" --confidential \
  --redirect-uri https://wiki.example.com/oauth/callback \
  --post-logout-redirect-uri https://wiki.example.com/

# Browser or native application without a secret
idctl application add --as you@example.com \
  --client-id orders-web --redirect-uri https://orders.example.com/callback
```

The same over HTTP. The API takes the digest of the secret, never the secret
itself; `idctl hash-secret --generate` creates both:

```sh
curl https://id.example.com/v1/applications \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{
    "clientId": "wiki",
    "name": "Team wiki",
    "redirectUris": ["https://wiki.example.com/oauth/callback"],
    "postLogoutRedirectUris": ["https://wiki.example.com/"],
    "secretHash": "sha256:…"
  }'
```

| API field | `idctl` option | Meaning |
| --- | --- | --- |
| `clientId` | `--client-id` | 3–100 letters, digits, `.`, `_` or `-`. Must not start with `svc_` and cannot be changed later. UUIDs are reserved for self-registered clients. |
| `name` | `--name` | Shown on the consent page. Defaults to the client ID. |
| `redirectUris` | `--redirect-uri` (repeatable) | Exact redirect URIs, at least one. HTTPS for `web`; `native` also allows HTTP on loopback and the private schemes in `IDENTITY_NATIVE_REDIRECT_SCHEMES` or with a dot in their name. |
| `postLogoutRedirectUris` | `--post-logout-redirect-uri` (repeatable) | Optional, same rules. |
| `applicationType` | `--type` | `web` or `native`. Defaults to `web` when every redirect URI is HTTPS. |
| `secretHash` | `--confidential` | Makes the client confidential. Only the digest is stored. Without it the client is public and relies on PKCE. |

Change an application with `idctl application update` or
`PATCH /v1/applications/{clientId}`. A list you pass replaces the whole list.
`idctl application rotate` issues a new secret, and the old one stops working
immediately. Over HTTP, send a new `secretHash`; `null` makes the client public
(`--public` in `idctl`).

## Connecting the application

| Setting | Value |
| --- | --- |
| Issuer / discovery URL | `<issuer>` |
| Client ID | the client ID you registered |
| Client secret | the generated secret (confidential clients only) |
| Client authentication | `client_secret_basic`, or none for public clients |
| Scopes | `openid profile email`, plus `offline_access` for refresh tokens |
| PKCE | S256 (required) |

All clients use the authorization code flow.

## Sign-in page branding

Each application can have its own accent color (the main button) and logo on
the login, two-step verification and consent pages. Without branding they use
the Nightmoss default. Changes are visible on the next page a person opens.

- **Console:** Applications → application → Sign-in page branding.
- **`idctl`:** without a change option it shows the current branding.

  ```sh
  idctl application branding --client-id wiki --accent-color '#285A46' --logo wiki.png --as you@example.com
  idctl application branding --client-id wiki --reset --as you@example.com
  ```

  In a container, pass a logo from the host on standard input:
  `docker exec -i <container> idctl … --logo /dev/stdin < wiki.png`.
- **Management API:** `GET`, `PUT` and `DELETE` on
  `<issuer>/v1/application-branding?clientId=…` (URL-encode the client ID).
  `PUT` replaces the branding with a JSON object of two optional fields,
  `accentColor` (`#rrggbb`) and `logoPngBase64` (a PNG as standard base64, at
  most 64 KiB decoded). `DELETE` returns to the default.

The logo is embedded in the page, so the browser makes no separate request.

## Claims

| Scope | Claims |
| --- | --- |
| `openid` | `sub` — stable account identifier |
| `profile` | `name`, `preferred_username` |
| `email` | `email` when the login is an e-mail address; `email_verified` is always `false` because the provider does not verify addresses |

The claims are in the ID token and at the userinfo endpoint.

Applications should key their accounts on `sub`, not on `email`: logins can be
changed by an administrator.

## Calling an API on behalf of the person

Add the `resource` parameter and the API's scopes to the authorization and
token requests:

```
GET <issuer>/auth?response_type=code&client_id=orders-web
    &redirect_uri=https://orders.example.com/callback
    &scope=openid%20orders:read
    &resource=https://orders.example.com/api
    &code_challenge=…&code_challenge_method=S256&state=…
```

The access token is then a JWT for that API ([Protecting an API](resource-servers.md)).
Without `resource` the access token is opaque and only valid at the userinfo
endpoint.

## Self-registering clients (agents, MCP)

With `IDENTITY_ALLOW_DYNAMIC_REGISTRATION=true` clients can register at
`<issuer>/reg`; with `IDENTITY_ALLOW_CLIENT_METADATA_DOCUMENTS=true` an HTTPS
URL can serve as the client ID. Such clients are always public, must use PKCE,
show a consent page that names them as unverified, and can only receive the
scopes listed in a resource's `dynamicClientScopes`.

A registration that nobody authorizes is removed after one day. A used one stays
at least one day longer than its last refresh token.
