#!/usr/bin/env python3
"""Stage controls for the denial demo. `make tamper` / `make clear` / `make tampering`
run this in a python container on the compose network.

  admin.py tamper <service> <mode>   make a colour look compromised (gateway-side rewrite)
  admin.py clear [service]           restore one or all
  admin.py status                    current tampering and the available modes

Modes: off-palette (RT005), impostor (RT003), inject (RT006), exfil (RT002), crash (RT001).
Reads ADMIN_TOKEN or DOCKERHUE_ADMIN_TOKEN; BASE defaults to http://web:8080.
"""

import json
import os
import sys
import urllib.error
import urllib.request

BASE = os.environ.get("BASE", "http://web:8080").rstrip("/")
TOKEN = os.environ.get("ADMIN_TOKEN") or os.environ.get("DOCKERHUE_ADMIN_TOKEN", "")


def call(path, body=None):
    req = urllib.request.Request(
        f"{BASE}{path}",
        data=None if body is None else json.dumps(body).encode(),
        method="GET" if body is None else "POST",
        headers={"X-Admin-Token": TOKEN, "Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as err:
        sys.exit(f"HTTP {err.code}: {err.read().decode()}")


if not TOKEN:
    sys.exit("no admin token: run `make up` once to create .env")
args = sys.argv[1:]
if args[:1] == ["tamper"] and len(args) == 3:
    out = call("/admin/tamper", {"service": args[1], "mode": args[2]})
elif args[:1] == ["clear"] and len(args) <= 2:
    out = call("/admin/clear", {"service": args[1]} if len(args) == 2 else {})
elif args == ["status"]:
    out = call("/admin/tamper")
else:
    sys.exit(__doc__)
print(json.dumps(out, indent=2))
