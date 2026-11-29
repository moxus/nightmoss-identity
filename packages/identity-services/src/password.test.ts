import assert from "node:assert/strict";
import test from "node:test";
import { IdentityServiceError } from "./errors.js";
import {
  MINIMUM_PASSWORD_LENGTH,
  validatePassword,
} from "./password.js";

test("accepts passwords at the twelve-character minimum", () => {
  assert.equal(MINIMUM_PASSWORD_LENGTH, 12);
  assert.doesNotThrow(() => validatePassword("Aa1!xxxxxxxx", "user@example.test"));
});

test("reports the minimum when a password is too short", () => {
  assert.throws(
    () => validatePassword("Aa1!xxxxxxx", "user@example.test"),
    (error: unknown) =>
      error instanceof IdentityServiceError &&
      error.code === "weak_password" &&
      error.message === "Password must contain at least 12 characters",
  );
});
