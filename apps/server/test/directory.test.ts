import assert from "node:assert/strict";
import { test } from "node:test";
import type { IdentityService } from "@nightmoss-identity/identity-services";
import { accountDirectory } from "../src/directory.js";

test("a programming error is not reported as an unknown account", async () => {
  const failing = {
    findAccountById: async () => { throw new TypeError("broken"); },
  } as unknown as IdentityService;
  await assert.rejects(async () => accountDirectory(failing).findAccountById("usr_1"), /broken/u);
});
