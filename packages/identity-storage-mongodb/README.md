# Identity storage: MongoDB

Global Identity persistence in a dedicated MongoDB database and collection
namespace. A caller may provide a URI (the adapter owns the client) or a shared,
already-connected `MongoClient` (the caller owns the client).

Transactions use snapshot reads and majority writes. Production and integration
test deployments therefore need transaction support, normally a replica set or
sharded cluster. Set `IDENTITY_TEST_MONGODB_URI` to run the shared adapter
contract, for example `mongodb://127.0.0.1:27017/?replicaSet=rs0`. Without it the
contract is skipped locally and fails in CI.

Collection names are prefixed with `identity_` by default. Unique indexes cover
normalized user logins and the optional OIDC user-code/UID lookup keys.
