// dockerhue gateway.
//
// Polls every colour service, sends each answer to the runtime policy engine
// (OPA, the `policy` container), and only paints what the policy allows.
// Denials are broadcast over Server-Sent Events, so every wall and phone
// flashes red at the same moment. The same policy guards the MCP endpoint.
//
//   GET  /            wall: every tile, live            GET  /phone   one colour per phone
//   GET  /api         policy-checked state as JSON      GET  /events  SSE stream (hues, denial)
//   GET  /assign      ?seed= -> {lang}, hash routing    POST /mcp     MCP (Streamable HTTP)
//   POST /admin/tamper {service, mode}                  POST /admin/clear {service?}
//        (admin routes need X-Admin-Token)
const http = require("http");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { parseBody, TAMPER_MODES, tamper, readBody } = require("./lib/contract");
const { createPolicyClient } = require("./lib/policy");
const { Broadcaster } = require("./lib/sse");
const { createMcpHandler, SUPPORTED_VERSIONS } = require("./lib/mcp");
const { page, phonePage } = require("./lib/render");

const VERSION = "0.3.0";
const MAX_DENIALS = 50;

const SECURITY_HEADERS = {
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
};

const list = (value, fallback) =>
  (value || fallback)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

function loadConfig(env = process.env) {
  const config = {
    services: list(env.HUE_SERVICES, "go,python,node"),
    policyUrl: env.POLICY_URL || "http://policy:8080/v1/data/runtime/decision",
    adminToken: env.ADMIN_TOKEN || "",
    mcpToken: env.MCP_TOKEN || "",
    allowedOrigins: list(env.ALLOWED_ORIGINS, "http://localhost:8080,http://127.0.0.1:8080"),
    pollMs: Number(env.POLL_MS) || 2000,
    maxSseClients: Number(env.MAX_SSE_CLIENTS) || 200,
    adminTokenGenerated: false,
  };
  if (config.adminToken && config.adminToken.length < 16) {
    throw new Error("ADMIN_TOKEN must be at least 16 characters (or unset to generate one)");
  }
  if (!config.adminToken) {
    // Never an open admin endpoint: no token configured means a random one.
    config.adminToken = crypto.randomBytes(24).toString("base64url");
    config.adminTokenGenerated = true;
  }
  return config;
}

// Constant-time comparison for tokens.
function tokenMatches(given, expected) {
  const a = Buffer.from(String(given || ""));
  const b = Buffer.from(String(expected));
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

async function fetchService(name) {
  const res = await fetch(`http://${name}:8080/`, { signal: AbortSignal.timeout(1500) });
  return { status: res.status, text: await res.text() };
}

const STATIC = Object.fromEntries(
  [
    ["/app.js", "app.js", "text/javascript; charset=utf-8"],
    ["/phone.js", "phone.js", "text/javascript; charset=utf-8"],
    ["/style.css", "style.css", "text/css; charset=utf-8"],
  ].map(([route, file, type]) => [route, { type, body: fs.readFileSync(path.join(__dirname, "public", file)) }]),
);

function createGateway(config, { fetcher = fetchService, policy = createPolicyClient(config.policyUrl), log = console.log } = {}) {
  const { services } = config;
  const state = new Map(services.map((name) => [name, { name, lang: name, ok: false, state: "pending" }]));
  const tampering = new Map();
  const denials = [];
  const sse = new Broadcaster({ maxClients: config.maxSseClients });
  let lastSnapshot = "";
  let pollTimer = null;
  let polled = false;

  // One service, one answer, one policy decision.
  async function check(name) {
    const mode = tampering.get(name) || null;
    let raw;
    try {
      raw = await fetcher(name);
    } catch (err) {
      return { name, lang: name, ok: false, state: "down", error: err.message };
    }
    if (mode) raw = tamper(raw, mode, name, services);
    const denied = (rules) => ({ name, lang: name, ok: false, state: "denied", rules, tampered: mode });

    const parsed = parseBody(raw.text);
    if (parsed.error) return denied([parsed.error]);
    let decision;
    try {
      decision = await policy.decide({ service: name, status: raw.status, body: parsed.body });
    } catch (err) {
      return denied([`RT000: policy engine unavailable (${err.message}); failing closed`]);
    }
    if (!decision.allow) return denied(decision.deny);
    const { lang, color, host } = parsed.body;
    return { name, lang, color, host, ok: true, state: "ok" };
  }

  function recordDenial(result, source) {
    const entry = {
      at: new Date().toISOString(),
      service: result.name,
      source,
      rules: result.rules,
      tampered: result.tampered || null,
    };
    denials.unshift(entry);
    denials.length = Math.min(denials.length, MAX_DENIALS);
    sse.send("denial", entry);
    log(JSON.stringify({ event: "policy_denial", ...entry }));
    return entry;
  }

  const snapshot = () => services.map((name) => state.get(name));

  async function pollOnce() {
    const results = await Promise.all(services.map(check));
    for (const r of results) {
      const prev = state.get(r.name);
      const changed = !prev || prev.state !== "denied" || JSON.stringify(prev.rules) !== JSON.stringify(r.rules);
      if (r.state === "denied" && changed) recordDenial(r, "poll");
      state.set(r.name, r);
    }
    polled = true;
    const next = JSON.stringify(results);
    if (next !== lastSnapshot) {
      lastSnapshot = next;
      sse.send("hues", results);
    }
    return results;
  }

  function start() {
    const loop = async () => {
      try {
        await pollOnce();
      } catch (err) {
        log(JSON.stringify({ event: "poll_error", error: err.message }));
      }
      pollTimer = setTimeout(loop, config.pollMs);
    };
    loop();
  }

  const current = async () => (polled ? snapshot() : pollOnce());

  const mcp = createMcpHandler({ services, check, current, recordDenial, version: VERSION });

  const send = (res, status, body, type = "application/json") => {
    res.writeHead(status, { "Content-Type": type });
    res.end(type === "application/json" ? JSON.stringify(body, null, 2) : body);
  };

  async function readJson(req, limit) {
    const text = await readBody(req, limit);
    if (!text) return {};
    try {
      return JSON.parse(text);
    } catch {
      throw Object.assign(new Error("body is not JSON"), { status: 400 });
    }
  }

  async function handleAdmin(req, res, url) {
    if (!tokenMatches(req.headers["x-admin-token"], config.adminToken)) {
      log(JSON.stringify({ event: "admin_rejected", path: url.pathname }));
      return send(res, 403, { error: "admin token required (X-Admin-Token)" });
    }
    if (req.method === "GET" && url.pathname === "/admin/tamper") {
      return send(res, 200, { tampering: Object.fromEntries(tampering), modes: TAMPER_MODES });
    }
    if (req.method !== "POST") return send(res, 405, { error: "use POST" });
    const body = await readJson(req, 1024);

    if (url.pathname === "/admin/tamper") {
      if (!services.includes(body.service)) return send(res, 400, { error: `service must be one of ${services.join(", ")}` });
      if (!Object.hasOwn(TAMPER_MODES, body.mode)) return send(res, 400, { error: "unknown mode", modes: TAMPER_MODES });
      tampering.set(body.service, body.mode);
      log(JSON.stringify({ event: "admin_tamper", service: body.service, mode: body.mode }));
      await pollOnce(); // denial reaches every screen now, not on the next tick
      return send(res, 200, { service: body.service, mode: body.mode, effect: TAMPER_MODES[body.mode], result: state.get(body.service) });
    }
    if (url.pathname === "/admin/clear") {
      if (body.service !== undefined && !services.includes(body.service)) return send(res, 400, { error: "unknown service" });
      if (body.service) tampering.delete(body.service);
      else tampering.clear();
      log(JSON.stringify({ event: "admin_clear", service: body.service || "all" }));
      await pollOnce();
      return send(res, 200, { tampering: Object.fromEntries(tampering) });
    }
    return send(res, 404, { error: "not found" });
  }

  async function handleMcp(req, res) {
    const origin = req.headers.origin;
    if (origin && !config.allowedOrigins.includes(origin)) {
      return send(res, 403, { error: `origin ${origin} not allowed` }); // DNS-rebinding guard
    }
    if (config.mcpToken && !tokenMatches(String(req.headers.authorization || "").replace(/^Bearer /, ""), config.mcpToken)) {
      res.setHeader("WWW-Authenticate", 'Bearer realm="dockerhue"');
      return send(res, 401, { error: "bearer token required" });
    }
    if (req.method !== "POST") {
      res.setHeader("Allow", "POST");
      return send(res, 405, { error: "this server is stateless: POST JSON-RPC messages to /mcp" });
    }
    const version = req.headers["mcp-protocol-version"];
    if (version && !SUPPORTED_VERSIONS.includes(version)) {
      return send(res, 400, { error: `unsupported MCP-Protocol-Version ${version}` });
    }
    if (!String(req.headers["content-type"] || "").includes("application/json")) {
      return send(res, 415, { error: "Content-Type must be application/json" });
    }
    let msg;
    try {
      msg = JSON.parse(await readBody(req, 64 * 1024));
    } catch (err) {
      if (err.status) throw err;
      return send(res, 400, { jsonrpc: "2.0", id: null, error: { code: -32700, message: "parse error" } });
    }
    const out = await mcp(msg);
    if (out.body === null) {
      res.writeHead(202);
      return res.end();
    }
    return send(res, out.status, out.body);
  }

  function assign(seed) {
    const digest = crypto.createHash("sha256").update(seed).digest();
    return services[digest.readUInt32BE(0) % services.length];
  }

  async function route(req, res) {
    const url = new URL(req.url, "http://gateway.local");
    const p = url.pathname;

    if (p.startsWith("/admin/")) return handleAdmin(req, res, url);
    if (p === "/mcp") return handleMcp(req, res);
    if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: "method not allowed" });

    if (STATIC[p]) {
      res.setHeader("Cache-Control", "no-cache");
      return send(res, 200, STATIC[p].body, STATIC[p].type);
    }
    switch (p) {
      case "/":
        return send(res, 200, page(await current(), denials), "text/html; charset=utf-8");
      case "/phone":
        return send(res, 200, phonePage(), "text/html; charset=utf-8");
      case "/api":
        return send(res, 200, await current());
      case "/api/denials":
        return send(res, 200, denials);
      case "/healthz":
        return send(res, 200, { ok: true, version: VERSION, viewers: sse.size });
      case "/events":
        sse.add(req, res, [
          ["hues", snapshot()],
          ["denials", denials],
        ]);
        return;
      case "/assign": {
        const seed = url.searchParams.get("seed") || "";
        if (!/^[A-Za-z0-9_-]{8,128}$/.test(seed)) return send(res, 400, { error: "seed must be 8-128 URL-safe characters" });
        return send(res, 200, { lang: assign(seed) });
      }
      default:
        return send(res, 404, { error: "not found" });
    }
  }

  const server = http.createServer(async (req, res) => {
    for (const [k, v] of Object.entries(SECURITY_HEADERS)) res.setHeader(k, v);
    try {
      await route(req, res);
    } catch (err) {
      if (!res.headersSent) send(res, err.status || 500, { error: err.status ? err.message : "internal error" });
      if (!err.status) log(JSON.stringify({ event: "error", error: err.message }));
    }
  });

  function close() {
    clearTimeout(pollTimer);
    sse.close();
    server.close();
  }

  return { server, start, close, pollOnce, check, state, tampering, denials, sse, assign };
}

if (require.main === module) {
  const config = loadConfig();
  const gw = createGateway(config);
  gw.start();
  const port = Number(process.env.PORT) || 8080;
  gw.server.listen(port, () => {
    console.log(`dockerhue gateway ${VERSION} on :${port} -> ${config.services.join(", ")}; policy at ${config.policyUrl}`);
    if (config.adminTokenGenerated) {
      console.log(`admin token (generated, set DOCKERHUE_ADMIN_TOKEN in .env to pin it): ${config.adminToken}`);
    }
    if (!config.mcpToken) console.log("MCP endpoint /mcp is open (read-only tools); set DOCKERHUE_MCP_TOKEN to require a bearer token");
  });
  for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => gw.close());
}

module.exports = { loadConfig, createGateway, tokenMatches, SECURITY_HEADERS, VERSION };
