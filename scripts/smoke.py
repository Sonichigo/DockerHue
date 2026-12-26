#!/usr/bin/env python3
"""End-to-end smoke test for a running dockerhue stack (make up, then make smoke).

`make smoke` runs this inside a python container on the compose network, so
nothing but Docker is needed on the host. Standard library only.

Checks:
  1. every colour service in compose.yaml answers and passes the runtime policy
  2. pages, assets and security headers; hash routing (/assign)
  3. MCP: initialize, tools/list, a tool call
  4. with ADMIN_TOKEN: the admin endpoint refuses a wrong token, then every
     tamper mode is denied by the expected RT rule, the denial reaches an SSE
     viewer, an MCP call on the tampered colour fails, and clearing recovers

Environment: BASE (default http://127.0.0.1:8080), ADMIN_TOKEN (optional),
MCP_TOKEN (optional), HUE_COMPOSE_FILE (default ../compose.yaml).
"""

import json
import os
import queue
import re
import sys
import threading
import time
import urllib.error
import urllib.request

BASE = os.environ.get("BASE", "http://127.0.0.1:8080").rstrip("/")
# make smoke passes .env in, so the DOCKERHUE_* names work too.
ADMIN_TOKEN = os.environ.get("ADMIN_TOKEN") or os.environ.get("DOCKERHUE_ADMIN_TOKEN", "")
MCP_TOKEN = os.environ.get("MCP_TOKEN") or os.environ.get("DOCKERHUE_MCP_TOKEN", "")
HERE = os.path.dirname(os.path.abspath(__file__))
COMPOSE = os.environ.get("HUE_COMPOSE_FILE", os.path.join(HERE, "..", "compose.yaml"))
HEX = re.compile(r"^#[0-9a-fA-F]{6}$")
PASS, FAIL = "\033[32mPASS\033[0m", "\033[31mFAIL\033[0m"
TAMPER_RULES = {"off-palette": "RT005", "impostor": "RT003", "inject": "RT006", "exfil": "RT002", "crash": "RT001"}
failures = 0


def check(label, ok, detail=""):
    global failures
    print(f"  [{PASS if ok else FAIL}] {label}" + (f" - {detail}" if detail else ""))
    failures += 0 if ok else 1
    return ok


def request(path, method="GET", body=None, headers=None, timeout=10):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{BASE}{path}", data=data, method=method, headers=headers or {})
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read()


def get_json(path, **kw):
    status, _, raw = request(path, **kw)
    return status, (json.loads(raw) if raw else None)


def expected_services():
    """Colour services = HUE_SERVICES in compose.yaml (CMP008 keeps it in sync)."""
    with open(COMPOSE) as f:
        match = re.search(r"HUE_SERVICES:[ \t]*([\w, -]+)", f.read())
    return [s.strip() for s in match.group(1).split(",") if s.strip()] if match else []


def mcp(method, params=None, rpc_id=1):
    headers = {"Accept": "application/json, text/event-stream"}
    if MCP_TOKEN:
        headers["Authorization"] = f"Bearer {MCP_TOKEN}"
    return get_json("/mcp", method="POST", body={"jsonrpc": "2.0", "id": rpc_id, "method": method, "params": params or {}}, headers=headers)


class SseListener(threading.Thread):
    """Collects (event, data) pairs from /events on a background thread."""

    def __init__(self):
        super().__init__(daemon=True)
        self.events = queue.Queue()

    def run(self):
        try:
            with urllib.request.urlopen(f"{BASE}/events", timeout=60) as resp:
                event = None
                for line in resp:
                    line = line.decode().rstrip("\n")
                    if line.startswith("event: "):
                        event = line[7:]
                    elif line.startswith("data: ") and event:
                        self.events.put((event, json.loads(line[6:])))
                        event = None
        except Exception as exc:  # noqa: BLE001
            self.events.put(("error", str(exc)))

    def wait_for(self, predicate, timeout=8):
        deadline = time.time() + timeout
        while time.time() < deadline:
            try:
                event, data = self.events.get(timeout=max(0.1, deadline - time.time()))
            except queue.Empty:
                break
            if predicate(event, data):
                return data
        return None


def wait_until(fn, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        result = fn()
        if result:
            return result
        time.sleep(0.5)
    return None


print(f"\ndockerhue smoke test against {BASE}")

# 1. every colour answers and passes the runtime policy ----------------------
print("\nruntime policy")
expected = expected_services()


def all_ok():
    try:
        status, hues = get_json("/api")
    except Exception:  # noqa: BLE001 - stack may still be starting
        return None
    return hues if status == 200 and all(h.get("ok") for h in hues) else None


hues = wait_until(all_ok, timeout=30)
if hues is None:
    try:
        _, hues = get_json("/api")
    except Exception as exc:  # noqa: BLE001
        check("gateway reachable", False, str(exc))
        sys.exit(1)
names = [h.get("name") for h in hues]
check("one entry per colour in HUE_SERVICES", names == expected, f"got {names}, expected {expected}")
for h in hues:
    if h.get("ok"):
        check(f"{h['name']} allowed by policy", h.get("lang") == h["name"] and bool(HEX.match(str(h.get("color")))), f"{h.get('color')} from {h.get('host')}")
    else:
        check(f"{h['name']} allowed by policy", False, f"{h.get('state')}: {h.get('rules') or h.get('error')}")

# 2. pages, headers, hash routing --------------------------------------------
print("\npages")
for path in ("/", "/phone", "/app.js", "/phone.js", "/style.css", "/healthz"):
    status, headers, _ = request(path)
    csp = headers.get("Content-Security-Policy", "")
    check(f"GET {path}", status == 200 and "default-src 'none'" in csp and headers.get("X-Content-Type-Options") == "nosniff", f"HTTP {status}")
_, a = get_json("/assign?seed=smoke-test-seed-0001")
_, b = get_json("/assign?seed=smoke-test-seed-0001")
check("/assign routes a seed to a stable colour", a == b and a.get("lang") in expected, str(a))

# 3. MCP ---------------------------------------------------------------------
print("\nMCP")
status, init = mcp("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "smoke", "version": "1"}})
check("initialize", status == 200 and init.get("result", {}).get("serverInfo", {}).get("name") == "dockerhue", f"HTTP {status}")
_, tools = mcp("tools/list", rpc_id=2)
tool_names = [t["name"] for t in tools.get("result", {}).get("tools", [])]
check("one tool per colour", tool_names == ["list_hues"] + [f"hue_{s}" for s in expected], str(tool_names))
probe = expected[-1] if expected else "go"
_, call = mcp("tools/call", {"name": f"hue_{probe}", "arguments": {}}, rpc_id=3)
res = call.get("result", {})
check(f"hue_{probe} returns its colour", not res.get("isError") and HEX.match(str(res.get("structuredContent", {}).get("color", ""))), json.dumps(res)[:120])

# 4. admin tamper -> policy denial -> flash -> recovery ----------------------
print("\nadmin tamper and denial broadcast")
status, _ = get_json("/admin/tamper", method="POST", body={"service": probe, "mode": "off-palette"}, headers={"X-Admin-Token": "wrong-token"})
check("admin refuses a wrong token", status == 403, f"HTTP {status}")

if not ADMIN_TOKEN:
    print("  (skipped tamper checks: set ADMIN_TOKEN, which make smoke reads from .env)")
else:
    admin = {"X-Admin-Token": ADMIN_TOKEN}
    listener = SseListener()
    listener.start()
    listener.wait_for(lambda e, _: e == "hues", timeout=5)  # connected
    for mode, rule in TAMPER_RULES.items():
        status, out = get_json("/admin/tamper", method="POST", body={"service": probe, "mode": mode}, headers=admin)
        rules = (out or {}).get("result", {}).get("rules", [])
        check(f"{mode}: denied by {rule}", status == 200 and any(r.startswith(rule) for r in rules), "; ".join(rules)[:140])
        seen = listener.wait_for(lambda e, d: e == "denial" and d.get("service") == probe and d.get("tampered") == mode)
        check(f"{mode}: denial broadcast to SSE viewers", seen is not None)
        get_json("/admin/clear", method="POST", body={"service": probe}, headers=admin)

    get_json("/admin/tamper", method="POST", body={"service": probe, "mode": "off-palette"}, headers=admin)
    _, call = mcp("tools/call", {"name": f"hue_{probe}", "arguments": {}}, rpc_id=4)
    res = call.get("result", {})
    check("MCP call on a tampered colour is a tool error", res.get("isError") is True and "RT005" in json.dumps(res), json.dumps(res)[:120])
    seen = listener.wait_for(lambda e, d: e == "denial" and d.get("source") == "mcp")
    check("MCP denial broadcast to SSE viewers", seen is not None)

    status, _ = get_json("/admin/clear", method="POST", body={}, headers=admin)
    recovered = wait_until(lambda: get_json("/api")[1][expected.index(probe)].get("ok"), timeout=10)
    check(f"{probe} recovers after clear", status == 200 and bool(recovered))

print(f"\n{'all checks passed' if failures == 0 else f'{failures} check(s) failed'}")
sys.exit(1 if failures else 0)
