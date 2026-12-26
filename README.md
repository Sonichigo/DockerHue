# dockerhue

Polyglot colour containers (Go, Python, Node, Rust, Java, and PHP) behind a
small gateway that paints each container's hue on a wall, on every phone in
the room, and for any AI agent over MCP. Four layers of governance decide
what ships and what is shown:

1. **Build gate:** OPA rules for every Dockerfile (what may be built)
2. **Compose gate:** OPA rules for `compose.yaml` (how it may run)
3. **Runtime policy:** an OPA server checks every answer from every
   container, live, before anyone sees it. A denial flashes every screen red.
4. **Policy engine lock:** OPA's own API only answers the gateway's question.

Built to run **inside a Docker Sandbox**: an AI agent gets its own microVM
with its own Docker Engine, builds and runs the whole stack, and has to
satisfy the policy, all without touching your host Docker daemon.

Docker with Compose is the only requirement. Every `make` target, including
the tests and the policy checks, runs in a container.

```sh
services/
  go/ python/ node/ rust/ java/ php/   colour services, each answers GET / with {lang,color,host}
  policy/             runtime policy engine: OPA server + authz.rego (locks OPA's API)
  web/                gateway on :8080: wall, /phone, /events (SSE), /mcp, /admin
policy/
  dockerfile.rego     build gate (HUE rules)       dockerfile_test.rego
  compose.rego        compose gate (CMP rules)     compose_test.rego
  runtime.rego        runtime policy (RT rules)    runtime_test.rego
scripts/
  smoke.py            end-to-end check, incl. tamper -> denial -> flash -> recovery
  admin.py            stage controls behind make tamper / make clear
compose.yaml          every service inherits the same hardening block
Makefile              make test | policy | up | smoke | tamper | clear | down
AGENT_TASK.md         prompt to paste into the sandboxed agent
.github/workflows/    CI: tests + gates, then build, run and smoke the real stack
```

## What you see

| URL | What |
|-----|------|
| `http://localhost:8080/` | the wall: one live tile per container, a red flash and a log line for every policy denial |
| `http://<your-ip>:8080/phone` | one colour per phone. The gateway hashes a random per-device seed to pick a language and writes it into the URL as `#/<lang>`. Every phone flashes red on any denial. |
| `http://localhost:8080/mcp` | MCP server (Streamable HTTP). Tools: `list_hues`, and one `hue_<lang>` per colour |
| `/api`, `/api/denials`, `/events`, `/healthz` | JSON state, the denial log, the SSE stream, health |

Updates are pushed over Server-Sent Events, so every screen changes at the
same moment. No refresh needed.

### The red flash

```sh
make tamper SERVICE=php MODE=off-palette   # php now looks compromised
make clear                                 # back to normal
```

`make tamper` asks the gateway (with the admin token from `.env`) to rewrite
one service's answer before the policy sees it. The runtime policy denies it,
the tile goes dark, and every wall and phone flashes red with the rule ID.

| Mode | The answer now... | Caught by |
|------|-------------------|-----------|
| `off-palette` | paints `#FF00FF` | RT005 |
| `impostor` | claims to be another colour | RT003 |
| `inject` | puts an `<img onerror>` in `host` | RT006 |
| `exfil` | carries an extra `env` field with a database URL | RT002 |
| `crash` | answers HTTP 500 | RT001 |

The same happens when an agent asks over MCP: `hue_php` returns a tool error
listing the rules, and the room sees the flash, marked "MCP tool call".

### Connect an agent over MCP

Any MCP client that speaks Streamable HTTP can use `http://localhost:8080/mcp`.
For Claude Code:

```sh
claude mcp add --transport http dockerhue http://localhost:8080/mcp
```

Set `DOCKERHUE_MCP_TOKEN` in `.env` to require `Authorization: Bearer <token>`.

## Governance

### 1. Build gate: `policy/dockerfile.rego` (`make policy-dockerfile`)

| Rule   | Denies                                                                  |
|--------|-------------------------------------------------------------------------|
| HUE001 | base image with `:latest` or no tag                                     |
| HUE002 | final stage with no `USER`, or `USER root` / `0`                        |
| HUE003 | `ADD` (use `COPY`)                                                      |
| HUE004 | missing `LABEL dockerhue.lang=<language>`                               |
| HUE005 | base image outside Docker Official Images, `gcr.io/distroless`, or the reviewed `trusted_publisher_images` list (today: `openpolicyagent/opa`) |
| HUE006 | `EXPOSE` missing 8080, or exposing any other port (gateway contract)    |
| HUE007 | `RUN curl ... \| sh` (piping a downloaded script into a shell)          |
| HUE008 | secrets in `ENV`, or secret-looking `ARG` defaults                      |
| HUE009 | shipping an SDK image (`golang`, `rust`, `*-jdk`, ...) as the final stage |
| HUE011 | `dockerhue.lang` that isn't a registered language (new colours need a reviewed policy change) |

Warning only: **HUE010**, the shipped image is pinned by tag rather than digest.

### 2. Compose gate: `policy/compose.rego` (`make policy-compose`)

| Rule   | Denies                                                                  |
|--------|-------------------------------------------------------------------------|
| CMP001 | any service except `web` publishing ports (the policy engine included)  |
| CMP002 | `privileged`, or host network / PID / IPC namespaces                    |
| CMP003 | host bind mounts, and the Docker socket in particular                   |
| CMP004 | writable root filesystem (`read_only: true` required; `/tmp` is tmpfs)  |
| CMP005 | missing `cap_drop: [ALL]`, or any `cap_add`                             |
| CMP006 | missing `security_opt: [no-new-privileges:true]`                        |
| CMP007 | missing memory limit or `pids_limit`                                    |
| CMP008 | `HUE_SERVICES` out of sync with the colour services in `compose.yaml`   |
| CMP009 | a service without a `dockerhue.role` label (`colour`, `gateway`, `policy`) |
| CMP010 | a secret-looking variable with a literal value; use `${VAR}` and `.env` |
| CMP011 | no runtime policy engine, more than one, or a gateway `POLICY_URL` that doesn't point at it |

`compose.yaml` satisfies CMP004–CMP007 once, in an `x-hardened` block every
service inherits.

### 3. Runtime policy: `policy/runtime.rego` (the `policy` container)

The gateway sends every answer from every container to the OPA server at
`POLICY_URL` and only paints what it allows. This happens on every poll (every
2 seconds) and on every MCP tool call.

| Rule   | Denies an answer that...                                               |
|--------|------------------------------------------------------------------------|
| RT001  | is not HTTP 200                                                         |
| RT002  | is not a JSON object of exactly `lang`, `color`, `host`                 |
| RT003  | claims to be a different service                                       |
| RT004  | comes from a service with no registered colour                          |
| RT005  | isn't `#RRGGBB`, or is outside the service's palette (± 24 per channel) |
| RT006  | has a `host` that isn't a plain hostname                                |

The gateway itself adds **GW001** (answer over 4 KB) and **GW002** (not
JSON), and **RT000**: if the policy engine is down or answers with anything
unexpected, every tile is denied (fail closed). A test checks that the runtime
palette and the build gate's registered languages name the same colours.

### 4. Policy engine lock: `services/policy/authz.rego`

OPA runs with `--authorization=basic`. Only `POST /v1/data/runtime/decision`
and `GET /health` answer; reading data, the query API, and pushing or deleting
policies all get 401, even from inside the compose network. The engine's
port is never published (CMP001).

### Policies are tested too

`make policy-test` runs `conftest verify` over `policy/*_test.rego` (HUE, CMP
and RT rules) and `opa test` over the engine lock. Each test breaks one rule
and asserts it fires. `make test-gateway` covers fail-closed behaviour, every
tamper mode, SSE fan-out, admin auth, hash routing and the MCP protocol.
`make test` runs both, and CI runs them on every push before building and
smoke-testing the real stack.

All six services pass every rule. The Rust service started out in
`challenge/rust/` with a Dockerfile that broke HUE001 to HUE004 on purpose; the agent
moved it to `services/rust/` and fixed it (see `RUNLOG.md`). To rerun that
exercise, restore the starter commit.

## Run it in a Docker Sandbox (2-hour runbook)

### 0:00 – 0:15 · Install and sign in

macOS (Apple silicon, Sonoma 14+):

```sh
brew trust docker/tap
brew install docker/tap/sbx
sbx login
```

Ubuntu 24.04+ (needs KVM; add yourself to the `kvm` group first):

```sh
curl -fsSL https://get.docker.com | sudo REPO_ONLY=1 sh
sudo apt install docker-sbx
sbx login
```

Windows 11: `winget install -h Docker.sbx`, then `sbx login`.

### 0:15 – 0:25 · Launch the sandbox

```sh
cd dockerhue
git init && git add -A && git commit -m "dockerhue starter"   # so you can diff what the agent changes
sbx run --name dockerhue --publish 8080:8080 claude
```

When prompted for the network preset, pick **Balanced** (default deny, common
dev registries allowed). Inside the agent, run `/login` if you use a Claude
subscription.

📸 Screenshot: the network-policy prompt and `sbx ls` from a second terminal
(it shows your folder is the only host path the agent can see).

### 0:25 – 1:00 · Let the agent work

Paste the contents of `AGENT_TASK.md` into the agent. Watch for, and capture:

- the first `make policy` failure on the Rust Dockerfile (4 violations, when starting from the starter commit)
- how the agent fixes each one (usually multi-stage build, pinned tags, `COPY`, `USER`)
- the green `make policy` run
- `curl localhost:8080/api` showing every service

Open `http://localhost:8080` on your host to see the tiles, and
`http://<your-ip>:8080/phone` on a phone.
If the page doesn't load, publish the port on the running sandbox:

```sh
sbx ports dockerhue --publish 8080:8080
```

📸 Screenshot: the tiles in your browser, and the red → green policy output.

### 1:00 – 1:15 · Prove the walls

From a second terminal on your host:

```sh
docker ps            # your host daemon: none of the dockerhue containers are here
sbx exec -it dockerhue bash -c "docker ps"   # they all live inside the sandbox
sbx policy ls        # the network rules in force
git diff --stat      # everything the agent changed, as an ordinary diff
```

Then the red flash, from the host:

```sh
sbx exec -it dockerhue bash -c "make tamper SERVICE=php MODE=impostor"
sbx exec -it dockerhue bash -c "make clear"
```

📸 Screenshot: the wall mid-flash, and `docker compose logs web` showing the
`policy_denial` line.

The `curl -sI https://example.org` step in the task shows what the Balanced
network policy does with a host outside the allowlist. Record exactly what
you see; don't assume.

Optional: open the dashboard with `sbx` and use its network panel to show
the blocked connection.

### 1:15 – 2:00 · Write the post

Suggested outline:

1. **Hook:** I gave an agent root on Docker and it still couldn't touch my machine.
2. **Setup:** what dockerhue is; the two walls (sandbox microVM + OPA gate).
3. **Run:** install, `sbx run`, the task prompt.
4. **The interesting part:** the policy failures and how the agent fixed them (paste RUNLOG.md excerpts).
5. **Proof:** host `docker ps` empty vs sandbox `docker ps` full; network policy result; `git diff`.
6. **Takeaway:** sandbox = blast radius for the agent; policy = blast radius for what it ships.

### Clean up

```sh
sbx stop dockerhue
sbx rm dockerhue
```

## Run it without a sandbox

```sh
make test     # policy unit tests + gateway tests (in containers)
make up       # creates .env with a random admin token, both gates, build, start
make smoke    # end-to-end check, including the denial flash and recovery
make tamper SERVICE=java MODE=exfil
make clear
make down
```

## Configuration

Set these in `.env` (gitignored; `make up` creates it). CMP010 rejects
literal secrets in `compose.yaml`.

| Variable | Default | Purpose |
|----------|---------|---------|
| `DOCKERHUE_ADMIN_TOKEN` | random, written by `make up` | `X-Admin-Token` for `/admin/*`; at least 16 characters |
| `DOCKERHUE_MCP_TOKEN` | unset (MCP open, read-only) | require `Authorization: Bearer` on `/mcp` |
| `DOCKERHUE_ALLOWED_ORIGINS` | `http://localhost:8080,http://127.0.0.1:8080` | browser origins allowed to call `/mcp` |

The gateway also reads `POLL_MS` (2000) and `MAX_SSE_CLIENTS` (200).

See [SECURITY.md](SECURITY.md) for what this does and doesn't protect against.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
