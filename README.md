# Nightmoss Identity

A small, self-hosted identity provider: OpenID Connect sign-in for people and
OAuth 2.1 access tokens for APIs, including machine-to-machine access. One
Node.js process, SQLite by default, no Java, no external services.

It started as the identity part of the Nightmoss CMS and lives here as a
standalone server that any application can use.

## API-first architecture

Every product feature must have a documented HTTP API. The console, CLI, and configuration file may provide additional ways to use it. A feature is complete when an integration test exercises its HTTP contract, including authorization and the resulting behavior. Reuse the same service for each entry point. Deployment-wide security policies, including token lifetimes, required MFA, and dynamic client registration, belong in deployment configuration.

## What it does

| Need | How |
| --- | --- |
| Sign people in to a web application | OpenID Connect authorization code flow with PKCE; confidential (`client_secret_basic`) and public clients; ID token with `sub`, `name`, `email` |
| Protect an API | Audience-bound RS256 JWT access tokens per resource (RFC 8707 resource indicators), validated offline against the JWKS |
| Service-to-service calls | Service accounts with `client_credentials` clients, limited to one resource and an explicit scope list; rotate and revoke at any time |
| Agents and MCP servers | Optional Dynamic Client Registration and Client ID Metadata Documents, restricted to scopes you allow |
| Account security | Argon2id passwords (12+ characters), optional or mandatory TOTP second factor, per-account sign-in throttling, rotating refresh tokens with reuse detection |
| Admin console | Browser-based management of people, applications, protected resources, service accounts and audit history at `<issuer>/admin/` |
| Operations | Signing-key rotation, audit log, health endpoints, offline admin tool (`idctl`) |

For the limits on upstream login, account recovery and authorization, see
[docs/security.md](docs/security.md) for the limits that matter.

## Quick start

Requires Node.js 24.7+ and pnpm 11.

```sh
pnpm install
pnpm build

cp .env.example .env                       # set IDENTITY_ISSUER
cp identity.example.json identity.json     # describe your APIs and applications

# First administrator (reads the password from standard input)
pnpm idctl bootstrap-admin --login you@example.com --name "Your Name"

pnpm start
```

`pnpm idctl` reads the same environment as the server; export the variables
from `.env` or run it as `node --env-file=.env apps/server/dist/admin.js`.

The OpenID Connect discovery document is at
`<issuer>/.well-known/openid-configuration`.

A container image builds from the `Containerfile`:

```sh
docker build -f Containerfile -t nightmoss-identity .
docker run --rm -p 8080:8080 -v identity-data:/data \
  -v ./identity.json:/config/identity.json:ro \
  -e IDENTITY_ISSUER=https://id.example.com nightmoss-identity
```

## Documentation

- [Configuration](docs/configuration.md) — environment variables and the
  resources/clients file
- [Sign-in for applications](docs/applications.md) — connecting an OIDC client
- [Machine-to-machine](docs/machine-to-machine.md) — service accounts and
  `client_credentials`
- [Protecting an API](docs/resource-servers.md) — validating access tokens
- [Administration](docs/administration.md) — `idctl` and the Management API
- [Security model](docs/security.md)

## Repository layout

| Path | Purpose |
| --- | --- |
| `apps/admin-ui` | Svelte and TypeScript administration console |
| `apps/server` | The server (`nightmoss-identity`) and the offline admin tool (`idctl`) |
| `packages/identity-oidc` | OpenID Provider built on `oidc-provider` |
| `packages/identity-services` | Accounts, passwords, second factor, service accounts |
| `packages/identity-api` | Management API and the account setup page |
| `packages/identity-core` | Domain types and the storage contract |
| `packages/identity-storage-sqlite`, `-mongodb` | Storage adapters |
| `packages/token-validation` | Access-token validation for Node.js resource servers |
| `packages/http-kit` | Shared HTTP error and request-policy helpers |

## Development

```sh
pnpm build && pnpm check && pnpm test
```
