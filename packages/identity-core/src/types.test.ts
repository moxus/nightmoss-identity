import assert from "node:assert/strict";
import test from "node:test";
import {
  identityId,
  isActiveIdentityAdministratorAssignment,
  type IdentityAdministratorAssignment,
} from "./types.js";

const assignedAt = "2026-07-23T00:00:00.000Z";
const userId = identityId<"user">("usr_administrator");

test("only an active explicit assignment grants Identity administration", () => {
  const active: IdentityAdministratorAssignment = {
    scope: "global",
    role: "identity-administrator",
    userId,
    status: "active",
    assignedAt,
    version: 0,
  };
  const revoked: IdentityAdministratorAssignment = {
    ...active,
    status: "revoked",
    revokedAt: "2026-07-24T00:00:00.000Z",
    revokedBy: identityId<"user">("usr_revoker"),
    version: 1,
  };

  assert.equal(isActiveIdentityAdministratorAssignment(active), true);
  assert.equal(isActiveIdentityAdministratorAssignment(revoked), false);
  assert.equal(isActiveIdentityAdministratorAssignment(null), false);
});
