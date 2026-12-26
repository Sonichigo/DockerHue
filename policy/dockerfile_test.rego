package main

import rego.v1

# Unit tests for policy/dockerfile.rego. Run with: make policy-test
# Inputs mirror what conftest's Dockerfile parser produces.

instr(cmd, stage, value) := {"Cmd": cmd, "Stage": stage, "Value": value, "Flags": []}

# A Dockerfile that passes every rule; each test breaks exactly one thing.
good := [
	instr("from", 0, ["golang:1.23-alpine", "AS", "build"]),
	instr("run", 0, ["go build -o /hue ."]),
	instr("from", 1, ["gcr.io/distroless/static-debian12:nonroot"]),
	instr("label", 1, ["dockerhue.lang", "go", "="]),
	instr("user", 1, ["65532:65532"]),
	instr("expose", 1, ["8080"]),
]

with_instr(extra) := array.concat(good, [extra])

has_rule(msgs, rule) if {
	some m in msgs
	startswith(m, rule)
}

test_good_dockerfile_passes if {
	count(deny) == 0 with input as good
}

test_hue001_latest if {
	has_rule(deny, "HUE001") with input as array.concat([instr("from", 0, ["node:latest"])], array.slice(good, 1, 6))
}

test_hue002_root_user if {
	has_rule(deny, "HUE002") with input as with_instr(instr("user", 1, ["root"]))
}

test_hue003_add if {
	has_rule(deny, "HUE003") with input as with_instr(instr("add", 1, ["app", "/app"]))
}

test_hue005_untrusted_registry if {
	has_rule(deny, "HUE005") with input as array.concat([instr("from", 0, ["randomuser/golang:1.23", "AS", "build"])], array.slice(good, 1, 6))
}

test_hue005_allow_listed_publisher if {
	not has_rule(deny, "HUE005") with input as array.concat(array.slice(good, 0, 2), [instr("from", 1, ["openpolicyagent/opa:1.22.4-static"])])
}

test_hue005_lookalike_publisher if {
	has_rule(deny, "HUE005") with input as array.concat(array.slice(good, 0, 2), [instr("from", 1, ["openpolicyagent/opa-tools:1.0"])])
}

test_hue005_publisher_on_other_registry if {
	has_rule(deny, "HUE005") with input as array.concat(array.slice(good, 0, 2), [instr("from", 1, ["evil.io/openpolicyagent/opa:1.22.4"])])
}

test_hue005_distroless_trusted if {
	not has_rule(deny, "HUE005") with input as good
}

test_hue006_missing_8080 if {
	has_rule(deny, "HUE006") with input as array.slice(good, 0, 5)
}

test_hue006_extra_port if {
	has_rule(deny, "HUE006") with input as with_instr(instr("expose", 1, ["9090/tcp"]))
}

test_hue007_curl_pipe_sh if {
	has_rule(deny, "HUE007") with input as with_instr(instr("run", 0, ["curl -fsSL https://get.example.sh | sh"]))
}

test_hue007_plain_curl_ok if {
	not has_rule(deny, "HUE007") with input as with_instr(instr("run", 0, ["curl -fsSLo /tmp/x https://example.com/x && sha256sum -c x.sha"]))
}

test_hue008_env_secret if {
	has_rule(deny, "HUE008") with input as with_instr(instr("env", 1, ["DB_PASSWORD", "hunter2", "="]))
}

test_hue008_arg_secret_default if {
	has_rule(deny, "HUE008") with input as with_instr(instr("arg", 0, ["API_TOKEN=abc"]))
}

test_hue008_arg_without_default_ok if {
	not has_rule(deny, "HUE008") with input as with_instr(instr("arg", 0, ["API_TOKEN"]))
}

test_hue008_normal_env_ok if {
	not has_rule(deny, "HUE008") with input as with_instr(instr("env", 1, ["MODE", "prod", "="]))
}

test_hue009_jdk_in_final_stage if {
	has_rule(deny, "HUE009") with input as [
		instr("from", 0, ["eclipse-temurin:21-jdk-alpine"]),
		instr("label", 0, ["dockerhue.lang", "java", "="]),
		instr("user", 0, ["65532"]),
		instr("expose", 0, ["8080"]),
	]
}

test_hue009_sdk_build_stage_ok if {
	not has_rule(deny, "HUE009") with input as good
}

test_hue010_is_a_warning_not_a_denial if {
	has_rule(warn, "HUE010") with input as good
	count(deny) == 0 with input as good
}

test_hue011_unregistered_language if {
	has_rule(deny, "HUE011") with input as with_instr(instr("label", 1, ["dockerhue.lang", "cobol", "="]))
}
