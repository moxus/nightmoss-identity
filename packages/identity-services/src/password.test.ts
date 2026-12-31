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

const weak = (error: unknown) =>
  error instanceof IdentityServiceError && error.code === "weak_password";

test("rejects common passwords however they are decorated", () => {
  for (const password of [
    "Password123!", "P@ssw0rd2026!", "Passwort-1234", "Welcome12345!", "1qaz2wsx3edC!",
    "Qwertz123456!", "Summer2026!!!", "Admin_Admin_1", "ChangeMe2026!", "!!Letmein2026",
  ])
    assert.throws(() => validatePassword(password, "user@example.test"), weak, password);
});

test("accepts passwords that only contain a common word", () => {
  for (const password of [
    "Correct-Horse_2026!", "Summer-Giraffe-71", "xK9#passVq27Lm", "Tr4ktor&Lampion", "7f!Q2zz90-aB13",
  ])
    assert.doesNotThrow(() => validatePassword(password, "user@example.test"), password);
});

test("a short login name does not rule out unrelated passwords", () => {
  assert.doesNotThrow(() => validatePassword("Tr4ktor&Lampion", "al@example.test"));
  assert.doesNotThrow(() => validatePassword("Tr4ktor&Lampion", "lam"));
  assert.throws(() => validatePassword("al@example.test-A1", "al@example.test"), weak);
  assert.throws(() => validatePassword("Tr4ktor&Christa", "christa@example.test"), weak);
});
