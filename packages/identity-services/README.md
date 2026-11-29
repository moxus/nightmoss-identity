# Identity services

Application services for first-party identity management:

- local Argon2id password credentials using the native Node.js crypto API;
- opaque browser sessions (only SHA-256 token hashes are persisted);
- user creation, direct password authentication, account lookup, browser-session
  login/logout, and disabling;
- a general persistence adapter factory matching `oidc-provider`'s adapter
  methods (`upsert`, `find`, `findByUserCode`, `findByUid`, `consume`,
  `destroy`, and `revokeByGrantId`).

OAuth payloads remain generic JSON so protocol-library upgrades do not require
new storage tables for every artifact model. Expired artifacts are hidden on
read. A worker may remove them later; reads deliberately do not delete records,
which avoids racing a concurrent renewal.

This package supplies domain services and persistence integration only. HTTP
routes, cookies, CSRF controls, and OIDC provider configuration belong to the server and
protocol packages.

`authenticatePassword` verifies credentials without creating a browser session,
which lets the OIDC interaction layer own its protocol flow.
