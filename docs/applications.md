# Sign-in for applications

Any OpenID Connect relying party works. Point it at the discovery document:

```
<issuer>/.well-known/openid-configuration
```

1. Add the application to `clients` in the configuration file
   ([Configuration](configuration.md)). For a server-side application create a
   secret:

   ```sh
   idctl hash-secret --generate
   ```

   Put `secretHash` in the file and give `secret` to the application.
2. Restart the provider.
3. Configure the application:

   | Setting | Value |
   | --- | --- |
   | Issuer / discovery URL | `<issuer>` |
   | Client ID | the `clientId` |
   | Client secret | the generated secret (confidential clients only) |
   | Client authentication | `client_secret_basic` |
   | Scopes | `openid profile email`, plus `offline_access` for refresh tokens |
   | PKCE | S256 (required) |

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
