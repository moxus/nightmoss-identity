import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { DatabaseSync } from "node:sqlite";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { errorLogFields } from "@nightmoss-identity/http-kit";
import { start } from "./support.js";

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

test("a failed clean-up is logged without its message", async (t) => {
  const { server, directory, environment } = await start(t);
  await server.close();
  const database = new DatabaseSync(join(directory, "data", "identity.sqlite"));
  database.exec(`
    INSERT INTO oauth_artifacts(model,id,json,expires_at,created_at,updated_at,version)
      VALUES('Session','old','{}','2020-01-01T00:00:00.000Z','2020-01-01','2020-01-01',0);
    CREATE TRIGGER refuse BEFORE DELETE ON oauth_artifacts BEGIN SELECT RAISE(ABORT,'secret-value'); END;
  `);
  database.close();
  const main = fileURLToPath(new URL("../src/main.js", import.meta.url));
  const child = spawn(process.execPath, ["--no-warnings", main], {
    env: { PATH: process.env.PATH ?? "", ...environment, IDENTITY_HTTP_PORT: "0" },
    stdio: ["ignore", "pipe", "inherit"],
  });
  t.after(() => child.kill());
  for await (const line of createInterface({ input: child.stdout })) {
    if (!line.includes("Could not remove expired OAuth artifacts")) continue;
    assert.doesNotMatch(line, /secret-value/u);
    const { err } = JSON.parse(line) as { err: { code: string; stack: string } };
    assert.equal(err.code, "ERR_SQLITE_ERROR");
    assert.match(err.stack, /\n\s+at /u);
    return;
  }
  assert.fail("The failure was not logged");
});
