# MCP gateway

`apps/mcp-gateway` puts Nightmoss Identity in front of an MCP server that only
knows a fixed bearer token. It is a separate process and container image.

```
MCP client ── OAuth access token ──▶ gateway ── internal token ──▶ MCP server
```

The gateway

- publishes [protected resource metadata](https://www.rfc-editor.org/rfc/rfc9728)
  and answers requests without a valid token with a matching 401 challenge, so
  MCP clients find the identity provider on their own;
- validates signature, issuer, audience, expiry and scopes of every request
  (see [Protecting an API](resource-servers.md));
- replaces the access token with the internal token and forwards only a fixed
  set of headers, in both directions. The MCP server never sees the user's token;
- binds each `Mcp-Session-Id` to the account and client that opened it. Handles
  that an MCP server returns inside its results are not covered. An account can
  hold 100 sessions; opening more drops its own least recently used one;
- ends a request or stream at the latest one minute after its token expired, so
  that withdrawn access also ends open connections;
- limits body size (2 MiB), requests per minute and requests in flight (16) per
  account and client. All clients of an account together get four times that;
- logs account, client, method, status and duration as JSON, never tokens or
  content. If the gateway itself answers with a 5xx status, `failure` names the
  reason and the type, code and stack of the errors behind it, without their
  messages;
- answers 503 while the signing keys cannot be loaded from the identity
  provider. Clients retry instead of asking for a new sign-in.

It serves only the MCP endpoint and its metadata; every other path is a 404.
Sessions are kept in memory: run one instance. After a restart clients
initialize again.

## Setup

Register the endpoint as a resource and assign the people who may use it.
`--dynamic-client-scopes` lets self-registered clients such as Claude and
ChatGPT request the scope:

```sh
idctl resource add --as you@example.com --name tool \
  --url https://tool.example.com/mcp --scopes tool:use \
  --service-account-scopes "" --dynamic-client-scopes tool:use
idctl user grant --as you@example.com --login you@example.com --resource tool
```

Build the image from the repository root:

```sh
docker build -f apps/mcp-gateway/Containerfile -t mcp-gateway .
```

## Monitoring

The gateway serves no separate health endpoint. Its protected resource metadata
(`/.well-known/oauth-protected-resource` followed by the path of the MCP
endpoint) answers without a token while the process runs. Whether the identity
provider and the MCP server behind it answer shows in the log: alert on entries
with a `failure` field.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `MCP_GATEWAY_RESOURCE` | required | Public URL of the MCP endpoint, exactly as registered. Its path is the path the gateway serves. |
| `MCP_GATEWAY_ISSUER` | required | Issuer URL of the identity provider. |
| `MCP_GATEWAY_SCOPES` | required | Scopes a token needs, all of them. |
| `MCP_GATEWAY_UPSTREAM_URL` | required | URL of the MCP server. |
| `MCP_GATEWAY_UPSTREAM_TOKEN_FILE` | required | File with the MCP server's bearer token. |
| `MCP_GATEWAY_AUDIENCE` | the resource | Expected `aud` claim, if the resource has a different audience. |
| `MCP_GATEWAY_RESOURCE_NAME` | host name | Name shown by clients. |
| `MCP_GATEWAY_HOST`, `MCP_GATEWAY_PORT` | `127.0.0.1`, `8080` | Listening address. Put a TLS proxy in front. |
| `MCP_GATEWAY_REQUESTS_PER_MINUTE` | `300` | Limit per account and client; an account gets four times that in total. |
