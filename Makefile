# Everything runs in Docker: the only host requirement is Docker with Compose.
CONFTEST_IMAGE := openpolicyagent/conftest:v0.56.0
OPA_IMAGE      := openpolicyagent/opa:1.22.4-static
NODE_IMAGE     := node:22-alpine
PYTHON_IMAGE   := python:3.13-alpine
NETWORK        := dockerhue_default

MOUNT    := -v "$(CURDIR)":/repo:ro -w /repo
CONFTEST := docker run --rm $(MOUNT) $(CONFTEST_IMAGE)
OPA      := docker run --rm $(MOUNT) $(OPA_IMAGE)
# Python on the compose network, with .env (tokens) passed in, never on the command line.
PYTHON   := docker run --rm --network $(NETWORK) $(MOUNT) --env-file .env -e BASE=http://web:8080 $(PYTHON_IMAGE) python -I

SERVICE ?= php
MODE    ?= off-palette

.PHONY: help policy policy-dockerfile policy-compose policy-test test-gateway test up smoke tamper clear tampering token logs status down

help:
	@echo "make test          policy unit tests (HUE, CMP, RT, OPA authz) + gateway tests"
	@echo "make policy        build gates: Dockerfile rules (HUE) + compose rules (CMP)"
	@echo "make up            create .env if missing, run both gates, build and start"
	@echo "make smoke         end-to-end check of the running stack, incl. the denial flash"
	@echo "make tamper        SERVICE=php MODE=off-palette: make a colour look compromised"
	@echo "make clear         undo every tamper           make tampering   show current tampering"
	@echo "make token | logs | status | down"

# A random admin token on first use. .env is gitignored; Compose reads it.
.env:
	@docker run --rm $(PYTHON_IMAGE) python -c "import secrets; print('DOCKERHUE_ADMIN_TOKEN=' + secrets.token_urlsafe(24))" > .env
	@echo "created .env with a random DOCKERHUE_ADMIN_TOKEN (gitignored)"

# Gate 1: what may be built. Every Dockerfile under services/ must pass.
policy-dockerfile:
	$(CONFTEST) test --policy policy services/*/Dockerfile

# Gate 2: how built images may run. compose.yaml must pass.
policy-compose:
	$(CONFTEST) test --namespace compose --policy policy compose.yaml

policy: policy-dockerfile policy-compose

# The policies are code too: prove every rule fires on a bad input.
#   conftest verify: HUE (build), CMP (compose) and RT (runtime) rules
#   opa test:        the lock on the policy engine's own API
policy-test:
	$(CONFTEST) verify --policy policy
	$(OPA) test services/policy -v

test-gateway:
	docker run --rm -v "$(CURDIR)/services/web":/app:ro -w /app $(NODE_IMAGE) node --test

test: policy-test test-gateway

# Nothing builds or runs unless both gates pass.
up: .env policy
	docker compose up --build -d
	@echo "wall:   http://localhost:8080/        phones: http://<this-machine>:8080/phone"
	@echo "MCP:    http://localhost:8080/mcp     admin token: make token"

smoke: .env
	$(PYTHON) scripts/smoke.py

tamper: .env
	$(PYTHON) scripts/admin.py tamper $(SERVICE) $(MODE)

clear: .env
	$(PYTHON) scripts/admin.py clear

tampering: .env
	$(PYTHON) scripts/admin.py status

token: .env
	@grep DOCKERHUE_ADMIN_TOKEN .env

logs:
	docker compose logs -f web policy

status:
	docker compose ps
	docker run --rm --network $(NETWORK) $(PYTHON_IMAGE) python -c "import urllib.request; print(urllib.request.urlopen('http://web:8080/api').read().decode())"

down:
	docker compose down
