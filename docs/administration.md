# Administration

## Browser console

After bootstrapping an administrator, open `<issuer>/admin/` and sign in
with that account. The console ships in the provider image. The same build
is available locally after `pnpm build` and `pnpm start`.

- **People** manages human accounts, their administrator role and their resource
  access, and issues setup and recovery credentials. Pass each credential to
  its recipient through a private channel.
- **Applications** manages OAuth clients (the software asking for access) and
  their [sign-in page branding](applications.md#sign-in-page-branding).
- **Resources** registers the existing APIs and MCP servers that accept issued
  tokens, and who may use them. The API itself must still
  [validate every token](resource-servers.md#what-to-check).
- **Service accounts** manages machine clients and their credentials.
- **Audit** shows recorded administrative activity.

Built-in and self-registered applications are listed but cannot be edited.

## `idctl`

`idctl` works directly on the data directory. It needs the same environment as
the server and no network login; whoever can read and write the data directory
is an administrator. In the container: `docker exec -it <container> idctl …`.

```
idctl bootstrap-admin --login <login> --name <display name>

idctl user list
idctl user show    --login <login>
idctl user add     --login <login> --name <display name>
idctl user update  --login <login> [--new-login <login>] [--name <display name>]
idctl user promote --login <login>
idctl user demote  --login <login>
idctl user recover --login <login>
idctl user disable --login <login>
idctl user enable  --login <login>

idctl user access     --login <login>
idctl user grant      --login <login> --resource <name>
idctl user revoke     --login <login> --resource <name>
idctl resource access --resource <name> [--mode assigned|all-people]

idctl application list
idctl application add      --client-id <id> --redirect-uri <url> [--confidential] …
idctl application update   --client-id <id> …
idctl application rotate   --client-id <id>
idctl application branding --client-id <id> [--accent-color <#rrggbb>] [--logo <PNG file>] [--reset]

idctl resource list
idctl resource add    --name <name> --url <url> --scopes <a,b> …
idctl resource update --name <name> …

idctl service-account list
idctl service-account add     --name <display name>
idctl service-account disable --service-account <id>
idctl service-account enable  --service-account <id>
idctl client add    --service-account <id> --name <name> --resource <name> --scopes <a,b>
idctl client list   --service-account <id>
idctl client rotate --client <client id>
idctl client revoke --client <client id>

idctl audit list [--limit <n>]
idctl hash-secret [--generate]
```

`idctl --help` lists every option. The options of `application` and `resource`
are explained in [Sign-in for applications](applications.md) and
[Protecting an API](resource-servers.md).

Every command except `bootstrap-admin` and `hash-secret` acts as an active
administrator: pass `--as <login>` or set `IDENTITY_ADMIN_LOGIN`. Changes are
recorded in the audit log under that administrator; reading is not recorded.
Results are printed as JSON. The exit code is 2 for a wrong command line and 1
when the operation fails.

### Adding a person

`idctl user add` prints a one-time setup credential. Give it to the person
together with the address `<issuer>/setup`; there they choose their password
([rules](security.md#defaults)).
`idctl user recover` does the same for a forgotten or compromised password. The
current password stops working immediately; redeeming the credential also removes
the enrolled second factor. It also gives a first password to a person whose
account was disabled before setup was completed and is enabled again. The
provider sends no e-mail.

## Management API

Everything the console and `idctl` do is available over HTTP below `<issuer>/v1` for
administrators, with an access token for the resource `<issuer>/v1` and the
scopes `identity:users:read` / `identity:users:write`. The built-in public
client `nightmoss-identity-cli` (redirect `http://127.0.0.1:<any port>/callback`)
exists for obtaining such a token.

| Method and path | Purpose |
| --- | --- |
| `GET /v1/users` | List people and service accounts; `kind` is `human` or `service` |
| `POST /v1/users` | Create a person (`login`, `displayName`). Returns the setup credential. |
| `GET /v1/users/{id}` | Read an account |
| `PATCH /v1/users/{id}` | Change `login` or `displayName`. Requires `If-Match: "<version>"`. |
| `POST /v1/users/{id}/disable`, `/reenable` | Disable or enable a person or service account |
| `POST /v1/users/{id}/recovery` | Issue a recovery credential for a person; ends the current password immediately |
| `GET`, `PUT`, `DELETE /v1/users/{id}/administrator` | Read, grant or revoke the administrator role. The last active administrator is protected. |
| `GET /v1/users/{id}/resource-access` | Resource access of a person |
| `GET /v1/applications`, `POST /v1/applications` | List applications or [register one](applications.md#registering-an-application) |
| `PATCH /v1/applications/{clientId}` | Update a managed application, including `secretHash` |
| `GET`, `PUT`, `DELETE /v1/application-branding?clientId=…` | Read, replace or reset [branding](applications.md#sign-in-page-branding) |
| `GET /v1/resources`, `POST /v1/resources` | List resources or [register one](resource-servers.md#registering-the-api) |
| `PATCH /v1/resources/{name}` | Update a managed resource and its scope policy |
| `GET`, `PUT /v1/resources/{name}/access` | Read [who has access](resource-servers.md#who-can-access-a-resource), or set `mode` |
| `PUT`, `DELETE /v1/resources/{name}/access/{id}` | Grant or remove a person's access |
| `POST /v1/service-accounts` | Create a service account (`displayName`) |
| `GET`, `POST /v1/service-accounts/{id}/clients` | List machine clients or create one (`clientName`, `resource`, `scopes`) |
| `POST /v1/clients/{clientId}/rotate-secret` | New secret for a machine client |
| `DELETE /v1/clients/{clientId}/revoke` | Revoke a machine client |
| `GET /v1/audit` | Audit log. Use `order=desc` for newest first. |

Three endpoints do not need an administrator token:

| Method and path | Purpose |
| --- | --- |
| `POST /v1/me/password` | Change one's own password (`currentPassword`, `newPassword`). Needs the person's own token with `identity:users:write`. |
| `POST /v1/credentials/redeem` | Set a password with a setup or recovery `credential`, like the page `<issuer>/setup` |
| `POST /v1/bootstrap` | Create the first administrator (`login`, `displayName`, `password`). Needs the header `X-Identity-Bootstrap-Token` and `IDENTITY_BOOTSTRAP_TOKEN_SHA256`; refused once an administrator exists. |

`/v1/users`, `/v1/audit` and the machine-client lists return pages: pass
`limit` (1–200, default 50) and `nextCursor` as `after`. The resource and
application lists are complete. Each of their records names its `source`:
`managed`, `builtin` or, for applications, `self-registered`. Only managed
records can be changed. They include a `version`; send it in the PATCH body to
detect an intervening edit.

A change takes effect for subsequent token requests. Previously issued access
tokens remain valid at external APIs until expiry.

The console uses an HTTP-only session cookie after administrator sign-in
with PKCE. Browser mutations also require the matching origin and CSRF token.
Existing bearer-token clients use the same management endpoints.

Service accounts cannot call the Management API.

## Health

`GET <issuer>/health/live` and `GET <issuer>/health/ready` (the latter also at
`/health/ready` when the issuer has a path).
