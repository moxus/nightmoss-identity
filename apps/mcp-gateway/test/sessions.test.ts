import assert from "node:assert/strict";
import { test } from "node:test";
import { SessionOwners } from "../src/sessions.js";

test("an account at its limit loses its own oldest session only", () => {
  const sessions = new SessionOwners(1_000, 2, 10, () => 0);
  assert.ok(sessions.claim("other", "b/x", "b"));
  assert.ok(sessions.claim("a1", "a/x", "a"));
  assert.ok(sessions.claim("a2", "a/y", "a"));
  assert.ok(sessions.use("a1", "a/x"));
  assert.ok(sessions.claim("a3", "a/z", "a"));
  assert.equal(sessions.use("a2", "a/y"), false);
  assert.ok(sessions.use("a1", "a/x"));
  assert.ok(sessions.use("a3", "a/z"));
  assert.ok(sessions.use("other", "b/x"));
});

test("a full table refuses new sessions until old ones are idle", () => {
  let clock = 0;
  const sessions = new SessionOwners(1_000, 2, 2, () => clock);
  assert.ok(sessions.claim("a", "a/x", "a"));
  assert.ok(sessions.claim("b", "b/x", "b"));
  assert.equal(sessions.claim("c", "c/x", "c"), false);
  assert.ok(sessions.use("a", "a/x"));
  assert.ok(sessions.use("b", "b/x"));
  clock = 1_001;
  assert.ok(sessions.claim("c", "c/x", "c"));
});

test("a session cannot be claimed by someone else", () => {
  const sessions = new SessionOwners(1_000, 2, 2, () => 0);
  assert.ok(sessions.claim("s", "a/x", "a"));
  assert.equal(sessions.claim("s", "b/x", "b"), false);
  assert.ok(sessions.claim("s", "a/x", "a"));
});
