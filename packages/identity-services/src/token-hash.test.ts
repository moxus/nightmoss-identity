import assert from "node:assert/strict";
import test from "node:test";
import { tokenHash } from "./token-hash.js";

test("retains existing token hashes and represents both URL-safe punctuation prefixes", () => {
  assert.equal(tokenHash("fixture-0"), "G7ytKTIPIIR6UVzIVAY82g3a6iDNz_RetrXg6e4V-9Q");
  assert.equal(tokenHash("fixture-54"), "h-2rx2v-zesYs_B13yQiBaGBcZy9stObfI0ZxQwCB79s");
  assert.equal(tokenHash("fixture-59"), "h_aN3XjJUAbk8h6ZQO1n1kEOKTlQqSzik30oFL2ZVaV0");
});
