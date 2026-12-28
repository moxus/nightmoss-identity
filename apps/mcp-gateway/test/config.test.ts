import assert from "node:assert/strict";
import { test } from "node:test";
import { loadConfiguration } from "../src/config.js";

const valid = {
  MCP_GATEWAY_RESOURCE: "https://tool.example.com/mcp",
  MCP_GATEWAY_ISSUER: "https://id.example.com",
  MCP_GATEWAY_SCOPES: "tool:read,tool:write",
  MCP_GATEWAY_UPSTREAM_URL: "http://127.0.0.1:9222/mcp",
  MCP_GATEWAY_UPSTREAM_TOKEN_FILE: "/run/secrets/token",
};
const load = (change: Record<string, string> = {}, token = "secret\n") =>
  loadConfiguration({ ...valid, ...change }, () => token);

test("reads a complete configuration with safe defaults", () => {
  const configuration = load();
  assert.equal(configuration.host, "127.0.0.1");
  assert.equal(configuration.port, 8080);
  assert.equal(configuration.audience, valid.MCP_GATEWAY_RESOURCE);
  assert.deepEqual(configuration.scopes, ["tool:read", "tool:write"]);
  assert.equal(configuration.upstreamToken, "secret");
});

test("refuses incomplete or unsafe values", () => {
  for (const name of Object.keys(valid))
    assert.throws(() => load({ [name]: "" }), new RegExp(name, "u"));
  for (const change of [
    { MCP_GATEWAY_RESOURCE: "http://tool.example.com/mcp" },
    { MCP_GATEWAY_RESOURCE: "https://tool.example.com" },
    { MCP_GATEWAY_RESOURCE: "https://TOOL.example.com/mcp" },
    { MCP_GATEWAY_ISSUER: "http://id.example.com" },
    { MCP_GATEWAY_ISSUER: "https://id.example.com/" },
    { MCP_GATEWAY_SCOPES: 'a"b' },
    { MCP_GATEWAY_UPSTREAM_URL: "http://user:pass@127.0.0.1/mcp" },
    { MCP_GATEWAY_PORT: "0" },
    { MCP_GATEWAY_REQUESTS_PER_MINUTE: "many" },
  ])
    assert.throws(() => load(change), JSON.stringify(change));
  assert.throws(() => load({}, "\n"));
  assert.throws(() => load({}, "two tokens"));
});
