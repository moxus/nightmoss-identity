# Identity storage: native SQLite

Global Identity persistence backed by Node.js `node:sqlite`. It uses one file,
normally `/identity/data.sqlite`, independently from all stack databases.

The adapter enables WAL mode, full synchronous writes, foreign keys, and a busy
timeout. Writes are serialized and transactions use `BEGIN IMMEDIATE`, so the
repository callback commits or rolls back atomically. Schema evolution is
tracked with SQLite `user_version`.

This package has no native addon dependency. The current Node.js runtime may
still print an experimental warning for `node:sqlite`.
