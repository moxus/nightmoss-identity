# Configuration

Deployment settings are environment variables. They are read once at start;
restart the server after a change.

Everything else lives in the database and is managed at run time through the
console, the Management API or `idctl`: people, service accounts,
[applications](applications.md) and [resources](resource-servers.md).

## Environment

| Variable | Default | Meaning |
| --- | --- | --- |
| `IDENTITY_ISSUER` | required | Public URL of the provider. HTTPS, except on loopback. May contain a path (`https://example.com/auth`); every endpoint then lives below it. |
| `IDENTITY_DATA_DIR` | `.data` | Holds `identity.sqlite` and `keys/` (signing keys, cookie and encryption secrets, mode 0600). |
| `IDENTITY_HTTP_HOST` / `IDENTITY_HTTP_PORT` | `127.0.0.1` / `8080` | Listener. |
| `IDENTITY_TRUSTED_PROXIES` | none | Comma-separated proxy addresses whose `X-Forwarded-*` headers are trusted. Needed for correct client addresses in rate limits. |
| `IDENTITY_STORAGE` | `sqlite` | `sqlite` or `mongodb`. |
| `IDENTITY_MONGODB_URI`, `IDENTITY_MONGODB_DATABASE` | – / `identity` | Used with `mongodb`. |
| `IDENTITY_BOOTSTRAP_TOKEN_SHA256` | none | Enables `POST <issuer>/v1/bootstrap` for creating the first administrator over HTTP. Base64url SHA-256 of a token you choose. Not needed when you use `idctl bootstrap-admin`. |
| `IDENTITY_REQUIRE_SECOND_FACTOR` | `false` | Everyone must enrol and use TOTP. |
| `IDENTITY_ALLOW_DYNAMIC_REGISTRATION` | `false` | Enables RFC 7591 registration at `<issuer>/reg`. |
| `IDENTITY_ALLOW_CLIENT_METADATA_DOCUMENTS` | `false` | Accepts HTTPS URLs as client IDs (Client ID Metadata Documents). |
| `IDENTITY_CLIENT_METADATA_HOSTS` | any | Restricts metadata documents to these host names. |
| `IDENTITY_NATIVE_REDIRECT_SCHEMES` | `cursor,vscode` | Private URI schemes native clients may redirect to. |
| `IDENTITY_ACCESS_TOKEN_TTL_SECONDS` | `600` | Lifetime of access tokens. |
| `IDENTITY_REFRESH_TOKEN_TTL_SECONDS` | `2592000` | How long a connection may stay unused (30 days). Every refresh issues a new refresh token with this lifetime. 5 minutes to 90 days. |
| `IDENTITY_GRANT_TTL_SECONDS` | `31536000` | How long a connection lasts after consent, however often it is used (one year). Then the person has to connect the application again. Up to five years; the server does not start if it is lower than `IDENTITY_REFRESH_TOKEN_TTL_SECONDS`, so to end connections sooner lower both. Changes apply to new connections; existing ones keep their end date. |
| `IDENTITY_REFRESH_TOKEN_RETRY_GRACE_SECONDS` | `0` | Deprecated and ignored. Reusing a rotated refresh token revokes the grant. |
| `IDENTITY_SIGNING_KEY_STAGING_SECONDS`, `IDENTITY_SIGNING_KEY_VERIFICATION_SECONDS` | `300` / `900` | How long a new signing key is published before it may sign, and how long the previous one stays published afterwards. See [Rotating the signing key](administration.md#rotating-the-signing-key). |

Both lifetimes apply in full to applications that request the `offline_access`
scope with `prompt=consent`. Otherwise refresh tokens also end with the browser
session in which the person signed in: on sign-out, or 8 hours after that
browser last used the provider.

## Behind a reverse proxy

Terminate TLS at the proxy, forward to the listener, and set
`IDENTITY_TRUSTED_PROXIES` to the proxy's address. The issuer must match the
public URL exactly.

## Backups

Back up the whole data directory. The database without `keys/` cannot be used
to sign tokens, and `keys/` is needed to read enrolled second factors.
