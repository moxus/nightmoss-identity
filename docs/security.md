# Security model

## Defaults

- Authorization code flow only, PKCE S256 required for every client. No
  implicit flow, no password grant.
- Access tokens: 10 minutes, bound to one audience. Refresh tokens rotate on
  every use; reuse of an old one revokes the whole grant.
- Stored only as SHA-256 digests: client secrets, refresh tokens,
  authorization codes, setup and recovery credentials.
- Passwords: Argon2id, 12 characters minimum. Sign-in is throttled per account
  and per address.
- Second factor: TOTP with single-use recovery codes; seeds are encrypted with
  a key that lives outside the database.
- Self-registration is off. When on, such clients are public, limited to
  `dynamicClientScopes`, and always shown a consent page.
- Client metadata documents are fetched over HTTPS from public addresses
  only (no loopback, private or link-local targets, checked at connect time),
  without following redirects, with a size and time limit.
- Redirect URIs match exactly; self-registered clients may only use loopback
  addresses, HTTPS, or the allowed private schemes.
- A disabled account, password change or recovery invalidates the account's
  sessions and refresh tokens.

## Things to know before relying on it

- **Offline validation window.** APIs validate tokens without calling the
  provider, so revocation reaches them when the access token expires (default
  10 minutes). The provider's own Management API checks the account on every
  request.
- **Resource access.** Identity checks a person’s resource assignment at authorization,
  code exchange and refresh. Each API enforces its own roles and object permissions.
- **Every account can use every configured client.** There is no per-client
  user assignment.
- **`email_verified` is always false.** Addresses are not verified.
- **Single instance.** Rate limits and key rotation state are per process; run
  one instance per data directory.
- **`idctl` trusts the filesystem.** Protect the data directory like a root
  credential, and back it up including `keys/`.
- **Account recovery.** An administrator issues a one-time recovery credential
  and gives it to the person through a separate channel.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository rather than a
public issue.
