# Administration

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
| `GET /v1/audit` | Audit log |
| `POST /v1/service-accounts` | Create a service account |
| `GET` / `POST /v1/service-accounts/{id}/clients` | List and create machine clients |
| `POST /v1/clients/{clientId}/rotate-secret` | New secret |
| `DELETE /v1/clients/{clientId}/revoke` | Revoke |
| `POST /v1/me/password` | Change one's own password |

Service accounts cannot call the Management API.

## Health

`GET <issuer>/health/live` and `GET <issuer>/health/ready` (the latter also at
`/health/ready` when the issuer has a path).
