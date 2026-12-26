// Gateway tests (node --test). The real policy runs in OPA (tested with
// conftest verify); here a stub stands in so the gateway's own behaviour is
// tested: fail-closed, tamper, SSE fan-out, admin auth, hash routing.
const { test } = require("node:test");
const assert = require("node:assert/strict");
const { createGateway, loadConfig, tokenMatches } = require("./server");
const { escapeHtml, page } = require("./lib/render");
const { parseBody } = require("./lib/contract");

const TOKEN = "test-admin-token-0123456789";
const COLOURS = { go: "#00ADD8", php: "#777BB4" };

// Minimal stand-in for policy/runtime.rego.
const stubPolicy = (seen = []) => ({
  async decide(input) {
    seen.push(input);
    const deny = [];
    const b = input.body;
    if (input.status !== 200) deny.push("RT001: not 200");
    if (typeof b !== "object" || b === null || Array.isArray(b)) deny.push("RT002: not an object");
    else {
      const extra = Object.keys(b).filter((k) => !["lang", "color", "host"].includes(k));
      if (extra.length) deny.push(`RT002: unexpected fields ${extra}`);
      if (b.lang !== input.service) deny.push(`RT003: claims to be ${b.lang}`);
      if (b.color !== COLOURS[input.service]) deny.push(`RT005: ${b.color} outside palette`);
      if (!/^[A-Za-z0-9._-]{1,64}$/.test(String(b.host))) deny.push("RT006: host");
    }
    return { allow: deny.length === 0, deny };
  },
});

const healthy = async (name) => ({ status: 200, text: JSON.stringify({ lang: name, color: COLOURS[name], host: `${name}-1` }) });

function gateway(overrides = {}, deps = {}) {
  const config = { ...loadConfig({ HUE_SERVICES: "go,php", ADMIN_TOKEN: TOKEN }), ...overrides };
  return createGateway(config, { fetcher: healthy, policy: stubPolicy(), log: () => {}, ...deps });
}

async function listen(gw) {
  await new Promise((resolve) => gw.server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${gw.server.address().port}`;
}

// Read SSE frames until `predicate` matches one, or time out.
async function waitForEvent(base, predicate, trigger) {
  const controller = new AbortController();
  const res = await fetch(`${base}/events`, { signal: controller.signal });
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  const deadline = setTimeout(() => controller.abort(), 3000);
  let triggered = false;
  try {
    for (;;) {
      const { value, done } = await reader.read();
      if (done) throw new Error("stream ended");
      buffer += decoder.decode(value, { stream: true });
      let idx;
      while ((idx = buffer.indexOf("\n\n")) >= 0) {
        const raw = buffer.slice(0, idx);
        buffer = buffer.slice(idx + 2);
        const event = (raw.match(/^event: (.+)$/m) || [])[1];
        const data = (raw.match(/^data: (.+)$/m) || [])[1];
        if (event && predicate(event, JSON.parse(data))) return { event, data: JSON.parse(data) };
      }
      if (!triggered && trigger) {
        triggered = true;
        await trigger();
      }
    }
  } finally {
    clearTimeout(deadline);
    controller.abort();
  }
}

test("parseBody denies oversized and non-JSON answers locally", () => {
  assert.match(parseBody("x".repeat(5000)).error, /^GW001/);
  assert.match(parseBody("not json").error, /^GW002/);
  assert.deepEqual(parseBody('{"a":1}').body, { a: 1 });
});

test("a compliant answer is painted", async () => {
  const gw = gateway();
  const r = await gw.check("go");
  assert.deepEqual(r, { name: "go", lang: "go", color: "#00ADD8", host: "go-1", ok: true, state: "ok" });
  gw.close();
});

test("a policy denial is never painted and carries the rule IDs", async () => {
  const gw = gateway({}, { fetcher: async () => ({ status: 200, text: '{"lang":"go","color":"#FF00FF","host":"h"}' }) });
  const r = await gw.check("go");
  assert.equal(r.ok, false);
  assert.equal(r.state, "denied");
  assert.equal(r.color, undefined);
  assert.match(r.rules[0], /^RT005/);
  gw.close();
});

test("fails closed when the policy engine is unreachable", async () => {
  const gw = gateway({}, { policy: { decide: async () => Promise.reject(new Error("connect ECONNREFUSED")) } });
  const r = await gw.check("go");
  assert.equal(r.ok, false);
  assert.match(r.rules[0], /^RT000: policy engine unavailable/);
  gw.close();
});

test("a dead service is down, not denied", async () => {
  const gw = gateway({}, { fetcher: async () => Promise.reject(new Error("fetch failed")) });
  const r = await gw.check("go");
  assert.equal(r.state, "down");
  gw.close();
});

test("every tamper mode is caught by a runtime rule", async () => {
  const expected = { "off-palette": "RT005", impostor: "RT003", inject: "RT006", exfil: "RT002", crash: "RT001" };
  const gw = gateway();
  for (const [mode, rule] of Object.entries(expected)) {
    gw.tampering.set("php", mode);
    const r = await gw.check("php");
    assert.equal(r.ok, false, mode);
    assert.ok(r.rules.some((m) => m.startsWith(rule)), `${mode} -> ${r.rules}`);
    assert.equal(r.tampered, mode);
  }
  gw.close();
});

test("escapes everything rendered into the page", () => {
  assert.equal(escapeHtml(`<b a="1">'&`), "&lt;b a=&quot;1&quot;&gt;&#39;&amp;");
  const html = page([{ name: "php", lang: "php", ok: false, state: "denied", rules: ["<script>alert(1)</script>"] }]);
  assert.ok(!html.includes("<script>alert(1)</script>"));
  assert.ok(html.includes("&lt;script&gt;"));
  assert.match(html, /class="tile denied" data-name="php">/); // no style: denied tiles never get a colour
});

test("serves /api, the pages and static assets with security headers", async () => {
  const gw = gateway();
  const base = await listen(gw);
  try {
    const api = await (await fetch(`${base}/api`)).json();
    assert.deepEqual(api.map((h) => [h.name, h.ok]), [["go", true], ["php", true]]);
    for (const p of ["/", "/phone", "/app.js", "/phone.js", "/style.css"]) {
      const res = await fetch(`${base}${p}`);
      assert.equal(res.status, 200, p);
      assert.match(res.headers.get("content-security-policy"), /script-src 'self'/);
      assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    }
    assert.equal((await fetch(`${base}/nope`)).status, 404);
  } finally {
    gw.close();
  }
});

test("/assign hashes a seed to the same language every time", async () => {
  const gw = gateway();
  const base = await listen(gw);
  try {
    const a = await (await fetch(`${base}/assign?seed=abcdef0123456789`)).json();
    const b = await (await fetch(`${base}/assign?seed=abcdef0123456789`)).json();
    assert.ok(["go", "php"].includes(a.lang));
    assert.deepEqual(a, b);
    assert.equal(gw.assign("abcdef0123456789"), a.lang);
    assert.equal((await fetch(`${base}/assign?seed=<script>`)).status, 400);
  } finally {
    gw.close();
  }
});

test("admin routes refuse a missing or wrong token", async () => {
  const gw = gateway();
  const base = await listen(gw);
  try {
    const post = (headers) =>
      fetch(`${base}/admin/tamper`, { method: "POST", headers, body: JSON.stringify({ service: "php", mode: "off-palette" }) });
    assert.equal((await post({})).status, 403);
    assert.equal((await post({ "X-Admin-Token": "wrong" })).status, 403);
    assert.equal(gw.tampering.size, 0);
  } finally {
    gw.close();
  }
});

test("tampering broadcasts a denial to every SSE client; clear restores", async () => {
  const gw = gateway();
  const base = await listen(gw);
  const admin = (p, body) =>
    fetch(`${base}${p}`, { method: "POST", headers: { "X-Admin-Token": TOKEN }, body: JSON.stringify(body) });
  try {
    await gw.pollOnce();
    const got = await waitForEvent(base, (e) => e === "denial", () => admin("/admin/tamper", { service: "php", mode: "off-palette" }));
    assert.equal(got.data.service, "php");
    assert.equal(got.data.tampered, "off-palette");
    assert.match(got.data.rules[0], /^RT005/);
    assert.equal(gw.state.get("php").state, "denied");

    assert.equal((await admin("/admin/tamper", { service: "php", mode: "rm -rf" })).status, 400);
    assert.equal((await admin("/admin/clear", {})).status, 200);
    assert.equal(gw.state.get("php").ok, true);
  } finally {
    gw.close();
  }
});

test("a repeated denial is broadcast once, not on every poll", async () => {
  const gw = gateway();
  gw.tampering.set("go", "impostor");
  await gw.pollOnce();
  await gw.pollOnce();
  await gw.pollOnce();
  assert.equal(gw.denials.length, 1);
  gw.close();
});

test("SSE viewers are capped", async () => {
  const gw = gateway({ maxSseClients: 1 });
  gw.sse.maxClients = 1;
  const base = await listen(gw);
  const first = new AbortController();
  try {
    const a = await fetch(`${base}/events`, { signal: first.signal });
    assert.equal(a.status, 200);
    const b = await fetch(`${base}/events`);
    assert.equal(b.status, 503);
  } finally {
    first.abort();
    gw.close();
  }
});

test("admin token: generated when unset, rejected when short", () => {
  const generated = loadConfig({});
  assert.equal(generated.adminTokenGenerated, true);
  assert.ok(generated.adminToken.length >= 24);
  assert.throws(() => loadConfig({ ADMIN_TOKEN: "hunter2" }), /at least 16/);
  assert.ok(tokenMatches(TOKEN, TOKEN));
  assert.ok(!tokenMatches("", TOKEN));
});
