package main

import rego.v1

# dockerhue policy gate: every service Dockerfile must pass these rules
# before `make up` is allowed to build or run anything.

# Names declared with `FROM ... AS <name>` are build stages, not images.
stage_aliases contains lower(instr.Value[2]) if {
	some instr in input
	instr.Cmd == "from"
	count(instr.Value) >= 3
	lower(instr.Value[1]) == "as"
}

from_images contains instr.Value[0] if {
	some instr in input
	instr.Cmd == "from"
}

# Rule 1: base images must be pinned (no :latest, no missing tag).
deny contains msg if {
	some image in from_images
	not lower(image) in stage_aliases
	image != "scratch"
	not contains(image, "@sha256:")
	not has_tag(image)
	msg := sprintf("HUE001: base image '%s' has no tag; pin a version", [image])
}

deny contains msg if {
	some image in from_images
	endswith(lower(image), ":latest")
	msg := sprintf("HUE001: base image '%s' uses :latest; pin a version", [image])
}

has_tag(image) if {
	parts := split(image, "/")
	contains(parts[count(parts) - 1], ":")
}

# Rule 2: the final stage must switch to a non-root user.
final_stage := max({instr.Stage | some instr in input})

final_users := [instr.Value[0] |
	some instr in input
	instr.Cmd == "user"
	instr.Stage == final_stage
]

deny contains "HUE002: final stage never sets USER; containers must not run as root" if {
	count(final_users) == 0
}

deny contains msg if {
	count(final_users) > 0
	last := final_users[count(final_users) - 1]
	split(last, ":")[0] in {"root", "0"}
	msg := sprintf("HUE002: final USER is '%s'; use a non-root user", [last])
}

# Rule 3: ADD hides remote fetches and archive extraction; use COPY.
deny contains "HUE003: use COPY instead of ADD" if {
	some instr in input
	instr.Cmd == "add"
}

# Rule 4: every image must declare which language/colour it is.
deny contains "HUE004: missing LABEL dockerhue.lang=<language>" if {
	not has_lang_label
}

has_lang_label if {
	some instr in input
	instr.Cmd == "label"
	some i
	instr.Value[i] == "dockerhue.lang"
}

# ---------------------------------------------------------------------------
# Supply chain
# ---------------------------------------------------------------------------

# Rule 5: base images come only from trusted sources: Docker Official Images
# (no registry or namespace, e.g. `python:3.12-slim`), Google distroless, or
# the explicitly allow-listed publisher images below.
trusted_image(image) if not contains(image, "/")

trusted_image(image) if startswith(image, "docker.io/library/")

trusted_image(image) if startswith(image, "gcr.io/distroless/")

# Named publisher images, each added through review. The runtime policy engine
# (services/policy) ships on OPA's own minimal static image.
trusted_publisher_images := {"openpolicyagent/opa"}

trusted_image(image) if {
	repo := split(split(image, "@")[0], ":")[0]
	repo in trusted_publisher_images
}

deny contains msg if {
	some image in from_images
	not lower(image) in stage_aliases
	image != "scratch"
	not trusted_image(image)
	msg := sprintf("HUE005: base image '%s' is not from a trusted source (Docker Official Images, gcr.io/distroless, or trusted_publisher_images)", [image])
}

# Rule 7: never pipe a downloaded script straight into a shell.
deny contains msg if {
	some instr in input
	instr.Cmd == "run"
	some cmd in instr.Value
	regex.match(`(curl|wget)[^|;&]*\|\s*(sudo\s+)?(sh|bash|ash|zsh)\b`, cmd)
	msg := sprintf("HUE007: RUN pipes a downloaded script into a shell: '%s'", [cmd])
}

# Rule 9: the final stage ships a runtime, not a compiler toolchain.
sdk_image(image) if regex.match(`^(docker\.io/library/)?(golang|rust|maven|gradle|gcc)(:|$)`, lower(image))

sdk_image(image) if contains(lower(image), "-jdk")

final_from := [instr.Value[0] |
	some instr in input
	instr.Cmd == "from"
	instr.Stage == final_stage
]

deny contains msg if {
	some image in final_from
	sdk_image(image)
	msg := sprintf("HUE009: final stage uses the SDK image '%s'; copy the build output into a runtime image", [image])
}

# Warning only: a tag can be re-pushed; a digest cannot. Reported for the image
# that ships (the final stage), not blocking.
warn contains msg if {
	some image in final_from
	image != "scratch"
	not contains(image, "@sha256:")
	msg := sprintf("HUE010: base image '%s' is pinned by tag, not digest; consider '@sha256:...' for reproducible builds", [image])
}

# ---------------------------------------------------------------------------
# Secrets
# ---------------------------------------------------------------------------

secret_name(name) if regex.match(`(?i)(password|passwd|secret|token|api_?key|private_?key|credential)`, name)

# Rule 8: secrets must not be baked into image layers through ENV or ARG.
# ENV values are parsed as [key, value, separator] triples.
deny contains msg if {
	some instr in input
	instr.Cmd == "env"
	some i
	i % 3 == 0
	name := instr.Value[i]
	secret_name(name)
	instr.Value[i + 1] != ""
	msg := sprintf("HUE008: ENV %s bakes a secret into the image; pass it at runtime instead", [name])
}

deny contains msg if {
	some instr in input
	instr.Cmd == "arg"
	some arg in instr.Value
	contains(arg, "=")
	name := split(arg, "=")[0]
	secret_name(name)
	msg := sprintf("HUE008: ARG %s has a default value that looks like a secret; build args are visible in image history", [name])
}

# ---------------------------------------------------------------------------
# Gateway contract
# ---------------------------------------------------------------------------

# Rule 6: every service listens on 8080 and nothing else, because the gateway
# only ever calls http://<service>:8080/.
exposed_ports := {split(port, "/")[0] |
	some instr in input
	instr.Cmd == "expose"
	some port in instr.Value
}

deny contains "HUE006: service must EXPOSE 8080 (the gateway calls every service on :8080)" if {
	not "8080" in exposed_ports
}

deny contains msg if {
	some port in exposed_ports
	port != "8080"
	msg := sprintf("HUE006: EXPOSE %s is outside the gateway contract; only 8080 is allowed", [port])
}

# Rule 11: the language label must name a registered language. Adding a new
# colour is a deliberate, reviewed policy change, not a side effect.
registered_languages := {"go", "python", "node", "rust", "java", "php", "gateway", "policy"}

deny contains msg if {
	some instr in input
	instr.Cmd == "label"
	some i
	instr.Value[i] == "dockerhue.lang"
	lang := instr.Value[i + 1]
	not lang in registered_languages
	msg := sprintf("HUE011: dockerhue.lang=%s is not a registered language; add it to registered_languages in policy/dockerfile.rego through review", [lang])
}
