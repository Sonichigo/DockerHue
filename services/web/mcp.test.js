// MCP endpoint tests (node --test).
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createGateway, loadConfig } = require("./server");

const COLOURS = { go: "#00ADD8", php: "#777BB4" };
const policy = {
  async decide(input) {
    const deny = input.body.color === COLOURS[input.service] ? [] : [`RT005: ${input.body.color} outside palette`];
    return { allow: deny.length === 0, deny };
  },
};
const fetcher = async (name) => ({ status: 200, text: JSON.stringify({ lang: name, color: COLOURS[name], host: `${name}-1` }) });

async function start(env = {}) {
  const config = loadConfig({ HUE_SERVICES: "go,php", ADMIN_TOKEN: "test-admin-token-0123456789", ...env });
  const gw = createGateway(config, { fetcher, policy, log: () => {} });
  await new Promise((resolve) => gw.server.listen(0, "127.0.0.1", resolve));
  const base = `http://127.0.0.1:${gw.server.address().port}`;
  let id = 0;
  const rpc = (method, params, headers = {}) =>
    fetch(`${base}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "application/json, text/event-stream", ...headers },
      body: JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }),
    });
  return { gw, base, rpc };
}

test("initialize negotiates the protocol version", async () => {
  const { gw, rpc } = await start();
  try {
    const ok = await (await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } })).json();
    assert.equal(ok.result.protocolVersion, "2025-06-18");
    assert.equal(ok.result.serverInfo.name, "dockerhue");
    assert.deepEqual(ok.result.capabilities, { tools: { listChanged: false } });
    const future = await (await rpc("initialize", { protocolVersion: "2099-01-01" })).json();
    assert.equal(future.result.protocolVersion, "2025-11-25");
  } finally {
    gw.close();
  }
});

test("one tool per colour, plus list_hues, all read-only", async () => {
  const { gw, rpc } = await start();
  try {
    const { result } = await (await rpc("tools/list")).json();
    assert.deepEqual(result.tools.map((t) => t.name), ["list_hues", "hue_go", "hue_php"]);
    assert.ok(result.tools.every((t) => t.annotations.readOnlyHint === true));
  } finally {
    gw.close();
  }
});

test("a tool call returns the policy-approved colour", async () => {
  const { gw, rpc } = await start();
  try {
    const { result } = await (await rpc("tools/call", { name: "hue_php", arguments: {} })).json();
    assert.equal(result.isError, undefined);
    assert.deepEqual(result.structuredContent, { lang: "php", color: "#777BB4", host: "php-1" });
  } finally {
    gw.close();
  }
});

test("a denied tool call is an error for the agent and a flash for the room", async () => {
  const { gw, rpc } = await start();
  try {
    gw.tampering.set("php", "off-palette");
    const { result } = await (await rpc("tools/call", { name: "hue_php", arguments: {} })).json();
    assert.equal(result.isError, true);
    assert.match(result.content[0].text, /Denied by dockerhue runtime policy/);
    assert.match(result.structuredContent.rules[0], /^RT005/);
    assert.equal(gw.denials[0].source, "mcp");
    assert.equal(gw.denials[0].service, "php");
  } finally {
    gw.close();
  }
});

test("protocol errors", async () => {
  const { gw, base, rpc } = await start();
  try {
    const unknownTool = await (await rpc("tools/call", { name: "hue_cobol" })).json();
    assert.equal(unknownTool.error.code, -32602);
    const unknownMethod = await (await rpc("resources/list")).json();
    assert.equal(unknownMethod.error.code, -32601);

    const post = (body, headers = { "Content-Type": "application/json" }) => fetch(`${base}/mcp`, { method: "POST", headers, body });
    assert.equal((await post(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }))).status, 202);
    assert.equal((await post("[]")).status, 400);
    assert.equal((await post("{not json")).status, 400);
    assert.equal((await post("{}", { "Content-Type": "text/plain" })).status, 415);
    assert.equal((await fetch(`${base}/mcp`)).status, 405);
    assert.equal((await rpc("ping", {}, { "MCP-Protocol-Version": "1999-01-01" })).status, 400);
  } finally {
    gw.close();
  }
});

test("rejects foreign origins (DNS rebinding guard)", async () => {
  const { gw, rpc } = await start();
  try {
    assert.equal((await rpc("ping", {}, { Origin: "https://evil.example" })).status, 403);
    assert.equal((await rpc("ping", {}, { Origin: "http://localhost:8080" })).status, 200);
  } finally {
    gw.close();
  }
});

test("MCP_TOKEN, when set, requires a bearer token", async () => {
  const { gw, rpc } = await start({ MCP_TOKEN: "mcp-token-0123456789" });
  try {
    const denied = await rpc("ping");
    assert.equal(denied.status, 401);
    assert.match(denied.headers.get("www-authenticate"), /Bearer/);
    assert.equal((await rpc("ping", {}, { Authorization: "Bearer mcp-token-0123456789" })).status, 200);
  } finally {
    gw.close();
  }
});
