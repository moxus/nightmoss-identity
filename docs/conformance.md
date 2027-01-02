# Standards and their tests

Each row is a requirement the provider relies on, and the automated test that
fails if it is no longer met. The tests run with `pnpm test`. The protocol itself
comes from [`oidc-provider`](https://github.com/panva/node-oidc-provider), which
is OpenID Certified; this table covers how it is configured and extended here.

| Standard | Requirement | Test |
| --- | --- | --- |
| RFC 8414 | Metadata is found from the issuer and repeats it exactly | “RFC 8414: metadata is served at the issuer's well-known addresses and matches it” |
| RFC 9207 | `iss` in successful and failed authorization responses | “RFC 9207: every authorization response names the issuer” |
| RFC 7636 | PKCE with S256 for every client | “RFC 7636 and 9700: a code is bound to its verifier, client and redirect URI” |
| RFC 9700 | Exact redirect URIs; no redirect to an unknown one | “RFC 7636 and 9700: a code is bound to its verifier, client and redirect URI” |
| RFC 9700 | Refresh tokens rotate; reuse ends the connection | “RFC 9700: reusing a code or a refresh token ends the connection” |
| RFC 7009 | Revocation ends the connection | “RFC 7009: revoking a refresh token ends its connection and unknown tokens are no error” |
| RFC 7591 | Registration is restricted to safe public clients | “restricted DCR persists public clients and rejects confidential metadata” |
| Client ID metadata documents | URL as client ID, unknown grant types ignored | “a metadata document may list grant types this provider does not offer” |
| Client ID metadata documents | Only public addresses are fetched | “the metadata fetch refuses internal targets before connecting” |
| RFC 8707 | A token is for exactly one resource | “RFC 9068 and 8707: an access token has the required type and claims for one resource” |
| RFC 9068 | `typ: at+jwt` and required claims are issued | “RFC 9068 and 8707: an access token has the required type and claims for one resource” |
| RFC 9068 | APIs refuse other token types and audiences | “requires an access-token type and rejects token-use confusion”, “accepts one of the configured exact audiences but rejects arrays and foreign resources” |
| RFC 9396 §2, §5 | Unknown types, fields and values are refused with `invalid_authorization_details` | “unknown and malformed details are refused” |
| RFC 9396 §3 | Details in pushed requests are checked too | “details an application asks for limit and preselect, but never decide” |
| RFC 9396 | The person decides; the request alone grants nothing | “nothing is granted without a valid selection” |
| RFC 9396 §6 | Token requests can only narrow what was granted | “token requests can narrow the selection but never widen it” |
| RFC 9396 §7 | The token response shows the granted details | “RFC 9396: the token response and the access token show the same granted details” |
| RFC 9396 §9 | A token carries only the details for its resource | “a token carries only the details of its own resource” |
| RFC 9396 §10 | Supported types are in the metadata | “RFC 8414: metadata is served at the issuer's well-known addresses and matches it” |
| OpenID Connect Core | `prompt=none` never grants anything new | “prompt=none cannot reuse the selection of another connection” |

Own rules on top of the standards:

| Rule | Test |
| --- | --- |
| Two connections of one client have separate selections | “two connections of one application in one browser keep their own selection” |
| A selection lasts as long as the connection | “a selection survives until the connection ends” |
| A limited connection never becomes an unlimited one | “turning the selection off ends limited connections instead of widening them” |
| No access if the API cannot name its entries | “a resource that cannot answer leads to no access” |
| A connection with a selection does not end another connection of the application | “a connection with a selection leaves the application's other connection alone” |
| A single connection can be ended | “an administrator turns the selection per connection on and off” |

## Deliberate limits

- Claims on top of RFC 9396: access tokens with details also carry `grant_id`. It identifies
  the connection and grants nothing.
- Details are not accepted for machine clients.
- All four fields `type`, `locations`, `identifier` and `actions` are required
  and no others are accepted, although RFC 9396 leaves that to the type.
