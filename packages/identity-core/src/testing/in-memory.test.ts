import { identityDatabaseAdapterContract } from "./adapter-contract.js";
import { InMemoryIdentityDatabaseAdapter } from "./in-memory.js";

identityDatabaseAdapterContract("in-memory", {
  create: () => new InMemoryIdentityDatabaseAdapter(),
});
