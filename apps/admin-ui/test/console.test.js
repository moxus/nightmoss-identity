import assert from "node:assert/strict";
import { test } from "node:test";
import { formatDate, request } from "../src/api.ts";

const FORM = "https://id.example.test/admin/#people/new";

test("leaving an edited form asks first and stays when declined", async () => {
  const window = new EventTarget();
  const document = Object.assign(new EventTarget(), { querySelector: () => form });
  let form = {};
  let answer = false;
  let questions = 0;
  let reached = 0;
  const location = { href: FORM };
  Object.assign(globalThis, {
    window, document, location,
    history: { pushState: (_state, _title, url) => { location.href = url; } },
    confirm: () => { questions += 1; return answer; },
  });
  const { forgetEdits, guardUnsavedInput, markEdited } = await import("../src/unsaved.ts");
  guardUnsavedInput();
  window.addEventListener("hashchange", () => { reached += 1; });
  const leave = () => {
    location.href = "https://id.example.test/admin/#people";
    window.dispatchEvent(new Event("hashchange"));
  };

  leave();
  assert.deepEqual([questions, reached], [0, 1], "nothing was edited");

  location.href = FORM;
  markEdited();
  leave();
  assert.deepEqual([questions, reached, location.href], [1, 1, FORM]);
  const unload = new Event("beforeunload", { cancelable: true });
  window.dispatchEvent(unload);
  assert.equal(unload.defaultPrevented, true);

  answer = true;
  leave();
  assert.deepEqual([questions, reached], [2, 2]);

  location.href = FORM;
  markEdited();
  forgetEdits();
  leave();
  assert.deepEqual([questions, reached], [2, 3], "saved input is not asked about");
  markEdited();
  form = null;
  leave();
  assert.deepEqual([questions, reached], [2, 4], "the form is gone");
});

test("requests end after a time limit and say what to check", async (t) => {
  t.mock.method(AbortSignal, "timeout", () => AbortSignal.abort(new DOMException("late", "TimeoutError")));
  t.mock.method(globalThis, "fetch", async (_url, { signal }) => { signal?.throwIfAborted(); return new Response("{}"); });
  await assert.rejects(request("users"), /^Error: The server did not answer in time\.$/u);
  await assert.rejects(request("users", { method: "POST" }), /check before you repeat it/u);
});

test("times name their time zone", () => {
  const zone = new Intl.DateTimeFormat(undefined, { timeZoneName: "short" })
    .formatToParts(new Date("2026-01-01T12:00:00Z")).find(({ type }) => type === "timeZoneName")?.value;
  assert.ok(zone);
  assert.ok(formatDate("2026-01-01T12:00:00Z").includes(zone));
});
