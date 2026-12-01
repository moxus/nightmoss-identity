# Administration

## Browser console

After bootstrapping an administrator, open `<issuer>/admin/` and sign in
with that account. The console ships in the provider image. The same build
is available locally after `pnpm build` and `pnpm start`.

- **People** manages human accounts and issues setup and recovery credentials.
  Pass each credential to its recipient through a private channel.
- **Applications** lists OAuth clients (the software asking for access).
- **Resources** registers the existing APIs and MCP endpoints that accept
  issued tokens. The resource owner must still validate the issuer, token
  audience and required scopes at its endpoint.
- **Service accounts** manages machine clients and their credentials.
- **Audit** shows recorded administrative activity.

Entries supplied by the operator configuration file are managed in that file.
Console-managed entries are stored in the provider database.

## `idctl`

`idctl` works directly on the data directory. It needs the same environment as
the server and no network login; whoever can read and write the data directory
is an administrator. In the container: `docker exec -it <container> idctl …`.

```
idctl bootstrap-admin --login <login> --name <display name>
idctl hash-secret [--generate]
idctl resources

idctl user list
idctl user add     --login <login> --name <display name>
idctl user promote --login <login>
idctl user recover --login <login>
idctl user disable --login <login>
idctl user enable  --login <login>

idctl service-account add --name <display name>
idctl client add    --service-account <id> --name <name> --resource <name> --scopes <a,b>
idctl client list   --service-account <id>
idctl client rotate --client <client id>
idctl client revoke --client <client id>
```

Everything except the first three commands is recorded in the audit log under
an administrator: pass `--as <login>` or set `IDENTITY_ADMIN_LOGIN`.

### Adding a person

`idctl user add` prints a one-time setup credential. Give it to the person
together with the address `<issuer>/setup`; there they choose their password.
`idctl user recover` does the same for a forgotten password and also removes
the enrolled second factor. The provider sends no e-mail.

## Management API

The same operations are available over HTTP below `<issuer>/v1` for
administrators, with an access token for the resource `<issuer>/v1` and the
scopes `identity:users:read` / `identity:users:write`. The built-in public
client `nightmoss-identity-cli` (redirect `http://127.0.0.1:<any port>/callback`)
exists for obtaining such a token.

| Method and path | Purpose |
| --- | --- |
| `GET /v1/users`, `POST /v1/users` | List and create people |
| `GET` / `PATCH /v1/users/{id}` | Read, rename |
| `POST /v1/users/{id}/disable`, `/reenable`, `/recovery` | Lifecycle |
| `GET`, `PUT`, `DELETE /v1/users/{id}/administrator` | Read, grant, or revoke administrator authority. The last active administrator is protected. |
| `GET`, `PUT`, `DELETE /v1/application-branding?clientId=…` | Read effective branding, replace it, or restore configuration defaults. See [configuration](configuration.md#app-specific-login-branding). |
| `GET /v1/audit` | Audit log. Use `order=desc` for newest first. |
| `GET` / `POST /v1/resources` | List protected resources or register an existing endpoint |
| `PATCH /v1/resources/{name}` | Update a managed resource and its scope policy |
| `GET` / `POST /v1/applications` | List OAuth applications or create a managed client |
| `PATCH /v1/applications/{clientId}` | Update a managed application's registration |
| `POST /v1/service-accounts` | Create a service account |
| `GET` / `POST /v1/service-accounts/{id}/clients` | List and create machine clients |
| `POST /v1/clients/{clientId}/rotate-secret` | New secret |
| `DELETE /v1/clients/{clientId}/revoke` | Revoke |
| `POST /v1/me/password` | Change one's own password |

Resource and application lists return an `items` array. Each record identifies
its `source`. API-managed records include a `version`; send that version in
the PATCH body to detect an intervening edit. A successful change takes
effect for subsequent token requests. Previously issued access tokens remain
valid at external APIs until expiry.

The console uses an HTTP-only session cookie after administrator sign-in
with PKCE. Browser mutations also require the matching origin and CSRF token.
Existing bearer-token clients use the same management endpoints.

Service accounts cannot call the Management API.

## Health

`GET <issuer>/health/live` and `GET <issuer>/health/ready` (the latter also at
`/health/ready` when the issuer has a path).
