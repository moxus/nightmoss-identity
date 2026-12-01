# Configuration

The server is configured with environment variables plus one JSON file that
lists the APIs it issues tokens for and the applications that sign people in.
Both are read once at start; restart the server after a change.

## Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| `IDENTITY_ISSUER` | required | Public URL of the provider. HTTPS, except on loopback. May contain a path (`https://example.com/auth`); every endpoint then lives below it. |
| `IDENTITY_DATA_DIR` | `.data` | Holds `identity.sqlite` and `keys/` (signing keys, cookie and encryption secrets, mode 0600). |
| `IDENTITY_CONFIG_FILE` | none | Path of the resources/clients file described below. |
| `IDENTITY_HTTP_HOST` / `IDENTITY_HTTP_PORT` | `127.0.0.1` / `8080` | Listener. |
| `IDENTITY_TRUSTED_PROXIES` | none | Comma-separated proxy addresses whose `X-Forwarded-*` headers are trusted. Needed for correct client addresses in rate limits. |
| `IDENTITY_STORAGE` | `sqlite` | `sqlite` or `mongodb`. |
| `IDENTITY_MONGODB_URI`, `IDENTITY_MONGODB_DATABASE` | – / `identity` | Used with `mongodb`. |
| `IDENTITY_BOOTSTRAP_TOKEN_SHA256` | none | Enables `POST <issuer>/v1/bootstrap` for creating the first administrator over HTTP. Base64url SHA-256 of a token you choose. Not needed when you use `idctl bootstrap-admin`. |
| `IDENTITY_REQUIRE_SECOND_FACTOR` | `false` | Everyone must enrol and use TOTP. |
| `IDENTITY_ALLOW_DYNAMIC_REGISTRATION` | `false` | Enables RFC 7591 registration at `<issuer>/reg`. |
| `IDENTITY_ALLOW_CLIENT_METADATA_DOCUMENTS` | `false` | Accepts HTTPS URLs as client IDs (Client ID Metadata Documents). |
| `IDENTITY_CLIENT_METADATA_HOSTS` | any | Restricts metadata documents to these host names. |
| `IDENTITY_NATIVE_REDIRECT_SCHEMES` | `cursor,vscode` | Private URI schemes self-registered native clients may redirect to. |
| `IDENTITY_ACCESS_TOKEN_TTL_SECONDS` | `600` | Lifetime of access tokens. |
| `IDENTITY_REFRESH_TOKEN_TTL_SECONDS` | `1209600` | Lifetime of refresh tokens (14 days). |
| `IDENTITY_REFRESH_TOKEN_RETRY_GRACE_SECONDS` | `0` | Deprecated. Older valid values are accepted for configuration compatibility. Reusing a rotated refresh token revokes the grant. |
| `IDENTITY_SIGNING_KEY_STAGING_SECONDS`, `IDENTITY_SIGNING_KEY_VERIFICATION_SECONDS` | `300` / `900` | Timing of signing-key rotation. |

## Resources and clients file

```json
{
  "resources": [
    {
      "name": "orders",
      "resource": "https://orders.example.com/api",
      "audience": "orders-api",
      "scopes": ["orders:read", "orders:write", "orders:admin"],
      "serviceAccountScopes": ["orders:read", "orders:write"],
      "dynamicClientScopes": []
    }
  ],
  "clients": [
    {
      "clientId": "wiki",
      "name": "Team wiki",
      "redirectUris": ["https://wiki.example.com/oauth/callback"],
      "postLogoutRedirectUris": ["https://wiki.example.com/"],
      "secretHash": "sha256:…"
    }
  ]
}
```

### `resources`

A resource is an API that accepts access tokens from this provider.

| Field | Meaning |
| --- | --- |
| `name` | Short name used when creating service-account clients. |
| `resource` | The exact value clients send as the `resource` parameter. An absolute URL. |
| `audience` | The `aud` claim of the issued tokens. Defaults to `resource`. |
| `scopes` | Every scope the API understands. `openid`, `profile`, `email` and `offline_access` are reserved. |
| `serviceAccountScopes` | Scopes that may be given to machine clients. Defaults to all scopes; use `[]` to forbid machine access. |
| `dynamicClientScopes` | Scopes self-registered clients may receive. Defaults to none. |

A token is always issued for exactly one resource and carries that resource's
audience, so a token for one API is useless at another.

The Management API of the provider itself is a built-in resource
(`<issuer>/v1`, audience `identity-management`).

### App-specific login branding

Administrators can manage branding for any exact client ID through `<issuer>/v1/application-branding?clientId=…`. URL-encode the client ID. GET returns the effective settings. PUT replaces them with a JSON object such as `{"accentColor":"#285A46"}`. Include `logoPngBase64` to supply the PNG bytes as standard base64 (64 KiB decoded maximum). An empty object selects the Nightmoss default. DELETE removes the database override and restores any file-provided branding. Changes are visible on the next interaction page and survive restart. Read and write operations require the usual management scopes and administrator authority.

To supply startup defaults in the file named by `IDENTITY_CONFIG_FILE`, add a top-level `loginBranding` object keyed by exact OIDC client ID. Both fields are optional.

```json
{
  "loginBranding": {
    "wiki": { "accentColor": "#285A46", "logoAsset": "wiki.png" }
  }
}
```

Place the PNG (up to 64 KiB) beside the configuration file and restart Identity. Identity embeds it in login, two-step verification and consent pages, so the browser makes no logo request. The accent sets the primary button color. Clients without an operator-assigned entry use the Nightmoss default, including self-registered clients.

### `clients`

Applications that sign people in. Clients listed here are trusted
configuration; they are never overwritten by self-registration.

| Field | Meaning |
| --- | --- |
| `clientId` | 3–100 characters. Must not start with `svc_`. |
| `name` | Shown on the consent page. |
| `redirectUris` | Exact redirect URIs. |
| `postLogoutRedirectUris` | Optional. |
| `secretHash` | Present for confidential clients. Create it with `idctl hash-secret --generate`; the file stores only the digest. Without it the client is public and relies on PKCE. |
| `applicationType` | `web` or `native`. Defaults to `web` when every redirect URI is HTTPS. |

All clients use the authorization code flow with PKCE (S256) and may request
refresh tokens with `offline_access`.

## Behind a reverse proxy

Terminate TLS at the proxy, forward to the listener, and set
`IDENTITY_TRUSTED_PROXIES` to the proxy's address. The issuer must match the
public URL exactly.

## Backups

Back up the whole data directory. The database without `keys/` cannot be used
to sign tokens, and `keys/` is needed to read enrolled second factors.
