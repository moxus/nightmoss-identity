import assert from "node:assert/strict";
import { test } from "node:test";
import { createPublicHttpsFetch, isPublicAddress } from "../src/index.js";

test("only public addresses count as public", () => {
  for (const address of [
    "127.0.0.1",
    "10.1.2.3",
    "172.16.0.1",
    "172.31.255.255",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "224.0.0.1",
    "255.255.255.255",
    "2002::1",
    "2001::1",
    "64:ff9b:1::1",
    "100::1",
    "::7f00:1",
    "0:0:0:0:0:ffff:808:808",
    "::1",
    "::",
    "fe80::1",
    "fd00::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "64:ff9b::a00:1",
    "not-an-address",
  ])
    assert.equal(isPublicAddress(address), false, address);
  for (const address of ["1.1.1.1", "172.32.0.1", "2606:4700:4700::1111"])
    assert.equal(isPublicAddress(address), true, address);
});

test("the metadata fetch refuses internal targets before connecting", async () => {
  const fetch = createPublicHttpsFetch({ timeoutMs: 2_000 });
  for (const url of [
    "http://example.com/client.json",
    "https://127.0.0.1/client.json",
    "https://[::1]/client.json",
    "https://169.254.169.254/latest/meta-data",
    "https://10.0.0.5/client.json",
    "https://user:pass@example.com/client.json",
    "https://example.com:8443/client.json",
    // Resolves to loopback: refused by the connection's own lookup.
    "https://localhost/client.json",
  ])
    await assert.rejects(fetch(url), Error, url);
  await assert.rejects(
    fetch("https://example.com/client.json", { method: "POST" }),
  );
});
