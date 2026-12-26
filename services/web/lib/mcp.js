// MCP server (Streamable HTTP transport, stateless, JSON responses).
//
// Each colour service is one tool: hue_go, hue_php, ... plus list_hues.
// A tool call asks the container live, and the answer goes through the same
// runtime policy as the wall. A denied answer is returned to the agent as a
// tool error *and* broadcast to every screen, so an agent can't quietly
// receive data the policy rejected.
const SUPPORTED_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26"];

const result = (id, value) => ({ status: 200, body: { jsonrpc: "2.0", id, result: value } });
const failure = (id, code, message, status = 200) => ({ status, body: { jsonrpc: "2.0", id, error: { code, message } } });
const noInput = { type: "object", properties: {}, additionalProperties: false };

function createMcpHandler({ services, check, current, recordDenial, version }) {
  const tools = [
    {
      name: "list_hues",
      title: "List every colour",
      description: "Current policy-checked state of every dockerhue colour container (ok, denied, or down).",
      inputSchema: noInput,
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    ...services.map((s) => ({
      name: `hue_${s}`,
      title: `${s} colour`,
      description: `Ask the ${s} container for its colour. The answer must pass dockerhue's runtime policy before it is returned; a denial is shown on every screen.`,
      inputSchema: noInput,
      annotations: { readOnlyHint: true, openWorldHint: false },
    })),
  ];

  async function callTool(id, params) {
    const name = params && params.name;
    if (name === "list_hues") {
      const hues = await current();
      const lines = hues.map((h) => (h.ok ? `${h.name}: ${h.color}` : `${h.name}: ${h.state}`));
      return result(id, { content: [{ type: "text", text: lines.join("\n") }], structuredContent: { hues } });
    }
    const service = typeof name === "string" && name.startsWith("hue_") ? name.slice(4) : null;
    if (!service || !services.includes(service)) return failure(id, -32602, `unknown tool: ${String(name)}`);

    const r = await check(service);
    if (r.ok) {
      return result(id, {
        content: [{ type: "text", text: `${service} is ${r.color} (container ${r.host})` }],
        structuredContent: { lang: r.lang, color: r.color, host: r.host },
      });
    }
    if (r.state === "denied") {
      recordDenial(r, "mcp");
      return result(id, {
        isError: true,
        content: [{ type: "text", text: `Denied by dockerhue runtime policy:\n- ${r.rules.join("\n- ")}` }],
        structuredContent: { denied: true, rules: r.rules },
      });
    }
    return result(id, { isError: true, content: [{ type: "text", text: `${service} is unreachable: ${r.error}` }] });
  }

  // Returns {status, body}; body null means "202 Accepted, no content".
  return async function handle(msg) {
    if (Array.isArray(msg)) return failure(null, -32600, "batch requests are not supported", 400);
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return failure(msg && msg.id !== undefined ? msg.id : null, -32600, "invalid JSON-RPC request", 400);
    }
    if (!("id" in msg)) return { status: 202, body: null }; // notification

    const { id, method, params } = msg;
    switch (method) {
      case "initialize": {
        const asked = params && params.protocolVersion;
        return result(id, {
          protocolVersion: SUPPORTED_VERSIONS.includes(asked) ? asked : SUPPORTED_VERSIONS[0],
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: "dockerhue", title: "dockerhue colours", version },
          instructions:
            "Each tool asks one colour container for its hue. Every answer is checked by an OPA runtime policy; denied answers come back as tool errors listing the rule IDs.",
        });
      }
      case "ping":
        return result(id, {});
      case "tools/list":
        return result(id, { tools });
      case "tools/call":
        return callTool(id, params);
      default:
        return failure(id, -32601, `method not found: ${method}`);
    }
  };
}

module.exports = { createMcpHandler, SUPPORTED_VERSIONS };
