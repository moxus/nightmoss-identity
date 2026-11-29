# Identity core

Storage-independent types, repository contracts, errors, and adapter contract
tests for the global Identity domain.

Identities are independent of the applications that use them; applications
refer to people and service accounts by their stable subject identifiers. The
`IdentityDatabaseAdapter` owns one global identity database and exposes
transaction-scoped repositories. Its `reads` view exists for read-only service
operations; writes are expected to run through `transaction`.

`@nightmoss-identity/identity-core/testing` exports an in-memory adapter and the reusable
`identityDatabaseAdapterContract`. Every durable adapter should run that
contract unchanged.
