# Security

dockerhue is a demo of layered governance for containers. It is built to run
on a laptop or inside a Docker Sandbox for a talk or a workshop, not to be
exposed to the internet. This page lists what it protects against, what it
doesn't, and how to report a problem.

## What the stack enforces

| Layer | Where | What it stops |
|-------|-------|---------------|
| Build gate (HUE001-HUE011) | `policy/dockerfile.rego`, `make policy` | unpinned or untrusted base images, root users, `ADD`, `curl \| sh`, secrets in layers, SDK images shipped, unregistered services |
| Compose gate (CMP001-CMP011) | `policy/compose.rego`, `make policy` | published ports on anything but the gateway, privileged mode, host namespaces and mounts, the Docker socket, writable root filesystems, missing capability drops / limits, hardcoded secrets, removing or bypassing the runtime policy engine |
| Runtime policy (RT001-RT006) | `policy/runtime.rego` in the `policy` container | any colour answer that is not HTTP 200, has extra fields, impersonates another service, is unregistered, is outside its palette, or carries markup |
| Policy engine lock | `services/policy/authz.rego` | anything inside the compose network reading OPA's data, replacing its policies, or using its query API; only the decision endpoint and `/health` answer |
| Gateway | `services/web` | rendering anything unescaped (strict CSP, `textContent` only), oversized responses, more than `MAX_SSE_CLIENTS` live viewers |

If the policy engine is unreachable or answers with anything unexpected, the
gateway denies every answer (fail closed, rule `RT000`).

## Caveats

- **Admin endpoint.** `/admin/*` needs the `X-Admin-Token` header, compared in
  constant time. `make up` writes a random token to `.env` (gitignored). If
  `ADMIN_TOKEN` is unset, the gateway generates one and prints it to its own
  log; there is never an unauthenticated admin route. A token shorter than 16
  characters stops the gateway from starting. Anyone who can read `.env` or
  `docker compose logs web` can drive the red-flash demo.
- **Tampering is simulated.** `make tamper` rewrites a service's answer
  inside the gateway, before the policy sees it. The colour containers are
  never modified. It shows what the runtime policy catches, not how a real
  compromise happens.
- **MCP endpoint.** `/mcp` exposes read-only tools. It rejects browser
  `Origin`s outside `ALLOWED_ORIGINS` (DNS-rebinding guard) and is otherwise
  open unless you set `DOCKERHUE_MCP_TOKEN`, which then requires
  `Authorization: Bearer <token>`. There is no rate limiting.
- **Plain HTTP.** Nothing is encrypted. Tokens cross the network in clear
  text, which is fine on localhost and not fine anywhere else. Put a TLS
  proxy in front before any wider use.
- **Audience page.** `/phone` and `/events` are open by design so phones need
  no login. The SSE viewer cap stops a crowd from exhausting the gateway,
  not a determined attacker.
- **Tags, not digests.** Base images are pinned by tag; `HUE010` warns about
  it. Pin digests before relying on reproducible builds.
- **Docker Sandbox.** When you run the stack in a Docker Sandbox, the sandbox's
  microVM and network policy are the outer wall. Outside one, the containers
  share your host's Docker daemon.

## Reporting a vulnerability

Please don't open a public issue. Use GitHub's private vulnerability
reporting on this repository (Security tab, "Report a vulnerability"), or
contact @sonichigo directly. I'll acknowledge within a week.
