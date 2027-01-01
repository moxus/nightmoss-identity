# Security model

## Defaults

- Authorization code flow only, PKCE S256 required for every client. No
  implicit flow, no password grant.
- Access tokens: 10 minutes, bound to one audience. Refresh tokens rotate on
  every use; reuse of an old one revokes the whole grant. A connection ends
  after 30 days without use and at the latest one year after consent
  ([settings](configuration.md#environment)).
- Stored only as SHA-256 digests: client secrets, refresh tokens,
  authorization codes, setup and recovery credentials.
- Passwords: Argon2id, at least 12 characters with three of lower-case letters,
  upper-case letters, digits and symbols. They must not contain the login name
  (or its part before the `@`, from four characters), start or end with a space,
  or consist of common words with digits and symbols added. The rules apply when a
  password is set; existing ones stay valid. Sign-in is throttled
  per account and per address, and changing one's own password per account.
- Second factor: TOTP with single-use recovery codes; seeds are encrypted with
  the dedicated key in `keys/totp-key.json`. Back up this file with the database.
  On the first upgraded startup, keep the existing CSRF secret in place so the server
  can preserve the encryption key for existing authenticators. Subsequent CSRF
  rotation is independent of TOTP. Every setup shows its
  own secret, which is stored only once it is confirmed. A setup is valid for the
  sign-in it was started in and ends with a credential change.
- Self-registration is off. When on, such clients are public, limited to
  `dynamicClientScopes`, and always shown a consent page.
- Client metadata documents are fetched over HTTPS from public addresses
  only (no loopback, private or link-local targets, checked at connect time),
  without following redirects, with a size and time limit. One address can cause
  30 fetches a minute; at most 500 documents are kept in memory.
- With [selection per connection](resource-servers.md#selection-per-connection),
  every connection has its own grant. Entries are checked against a fresh list
  from the API when the consent page is submitted, and a resource with this
  setting never gets a token without a selection. The list is fetched from a URL
  an administrator configures, with a 60-second token valid only there.
- Redirect URIs match exactly; self-registered clients and clients with a
  metadata document may only use loopback addresses, HTTPS, or the allowed private
  schemes. Their post-logout addresses must share an origin with a redirect URI.
- A disabled account, password change or recovery invalidates the account's
  sessions and refresh tokens. Sessions are bound to the credentials they were
  created with, so a request running at that moment cannot keep one alive.

## Things to know before relying on it

- **Offline validation window.** APIs validate tokens without calling the
  provider, so revocation reaches them when the access token expires (default
  10 minutes). The provider's own Management API checks the account and
  its administrator role on every request. Only the built-in console and CLI
  clients can obtain management tokens; service accounts cannot.
- **Resource access.** Identity checks a person’s resource assignment at authorization,
  code exchange and refresh. Each API enforces its own roles and object permissions.
- **Every person can sign in to every application.** There is no
  per-application user assignment; assignments exist for resources only.
- **`email_verified` is always false.** Addresses are not verified.
- **Single instance.** Rate limits and key rotation state are per process; run
  one instance per data directory.
- **`idctl` trusts the filesystem.** Protect the data directory like a root
  credential, and back it up including `keys/`.
- **Account recovery.** An administrator issues a one-time recovery credential
  and gives it to the person through a separate channel. The current password stops
  working when the credential is issued, not when it is redeemed. If the
  credential expires unused, issue another one; the old password stays void. The
  only administrator can always do this with `idctl user recover`.

## Reporting a vulnerability

Please open a private security advisory on the GitHub repository rather than a
public issue.
