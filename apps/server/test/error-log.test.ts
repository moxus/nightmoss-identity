import assert from "node:assert/strict";
import test from "node:test";
import { errorLogFields } from "@nightmoss-identity/http-kit";

test("logged errors keep the place but no values", () => {
  const error = Object.assign(new TypeError("duplicate key: person@example.test\n    at person@example.test:1:1"), {
    code: 11000,
    keyValue: { login: "person@example.test" },
  });
  const { err } = errorLogFields(error);
  assert.equal(err.type, "TypeError");
  assert.equal(err.code, 11000);
  assert.match(err.stack, /^TypeError\n\s+at .*error-log\.test\.js:\d+:\d+/u);
  assert.doesNotMatch(JSON.stringify(err), /person@/u);
  assert.deepEqual(errorLogFields("person@example.test"), { err: { type: "string", stack: "" } });
});
