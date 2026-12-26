package compose

import rego.v1

# Unit tests for policy/compose.rego. Run with: make policy-test

hardened := {
	"read_only": true,
	"cap_drop": ["ALL"],
	"security_opt": ["no-new-privileges:true"],
	"mem_limit": "128m",
	"pids_limit": 64,
}

good_web_env := {
	"HUE_SERVICES": "go",
	"POLICY_URL": "http://policy:8080/v1/data/runtime/decision",
	"ADMIN_TOKEN": "${DOCKERHUE_ADMIN_TOKEN:-}",
}

good := {"services": {
	"go": object.union(hardened, {"build": "./services/go", "labels": {"dockerhue.role": "colour"}}),
	"policy": object.union(hardened, {"build": {"context": ".", "dockerfile": "services/policy/Dockerfile"}, "labels": ["dockerhue.role=policy"]}),
	"web": object.union(hardened, {
		"build": "./services/web",
		"labels": {"dockerhue.role": "gateway"},
		"environment": good_web_env,
		"ports": ["8080:8080"],
	}),
}}

# object.union merges recursively, so drop the old entry first: removals must stick.
with_service(name, svc) := {"services": object.union(object.remove(good.services, [name]), {name: svc})}

with_go(patch) := with_service("go", object.union(good.services.go, patch))

with_web_env(patch) := with_service("web", object.union(good.services.web, {"environment": object.union(good_web_env, patch)}))

without(name) := {"services": object.remove(good.services, [name])}

has_rule(msgs, rule) if {
	some m in msgs
	startswith(m, rule)
}

test_good_compose_passes if {
	count(deny) == 0 with input as good
}

test_cmp001_colour_service_publishes_port if {
	has_rule(deny, "CMP001") with input as with_go({"ports": ["9000:8080"]})
}

test_cmp001_policy_engine_publishes_port if {
	has_rule(deny, "CMP001") with input as with_service("policy", object.union(good.services.policy, {"ports": ["8181:8080"]}))
}

test_cmp002_privileged if {
	has_rule(deny, "CMP002") with input as with_go({"privileged": true})
}

test_cmp002_host_network if {
	has_rule(deny, "CMP002") with input as with_go({"network_mode": "host"})
}

test_cmp003_docker_socket if {
	has_rule(deny, "CMP003") with input as with_go({"volumes": ["/var/run/docker.sock:/var/run/docker.sock"]})
}

test_cmp003_bind_mount_long_syntax if {
	has_rule(deny, "CMP003") with input as with_go({"volumes": [{"type": "bind", "source": "./data", "target": "/data"}]})
}

test_cmp003_named_volume_ok if {
	not has_rule(deny, "CMP003") with input as with_go({"volumes": ["cache:/cache"]})
}

test_cmp004_writable_rootfs if {
	has_rule(deny, "CMP004") with input as with_go({"read_only": false})
}

test_cmp005_cap_add if {
	has_rule(deny, "CMP005") with input as with_go({"cap_add": ["NET_ADMIN"]})
}

test_cmp006_new_privileges if {
	has_rule(deny, "CMP006") with input as with_go({"security_opt": []})
}

test_cmp007_memory_via_deploy_ok if {
	svc := object.remove(good.services.go, ["mem_limit"])
	not has_rule(deny, "CMP007") with input as with_service("go", object.union(svc, {"deploy": {"resources": {"limits": {"memory": "64m"}}}}))
}

test_cmp007_no_limits if {
	has_rule(deny, "CMP007") with input as with_service("go", object.remove(good.services.go, ["mem_limit", "pids_limit"]))
}

test_cmp008_service_missing_from_gateway if {
	has_rule(deny, "CMP008") with input as with_service("php", object.union(good.services.go, {"build": "./services/php"}))
}

test_cmp008_gateway_lists_unknown_service if {
	has_rule(deny, "CMP008") with input as with_web_env({"HUE_SERVICES": "go,ruby"})
}

test_cmp008_infrastructure_is_not_a_colour if {
	# the policy engine is not in HUE_SERVICES, and must not need to be
	not has_rule(deny, "CMP008") with input as good
}

test_cmp009_missing_role if {
	has_rule(deny, "CMP009") with input as with_service("go", object.remove(good.services.go, ["labels"]))
}

test_cmp009_unknown_role if {
	has_rule(deny, "CMP009") with input as with_go({"labels": {"dockerhue.role": "sidecar"}})
}

test_cmp010_hardcoded_token if {
	has_rule(deny, "CMP010") with input as with_web_env({"ADMIN_TOKEN": "hunter2"})
}

test_cmp010_hardcoded_token_list_syntax if {
	has_rule(deny, "CMP010") with input as with_go({"environment": ["API_KEY=abc123"]})
}

test_cmp010_interpolated_token_ok if {
	not has_rule(deny, "CMP010") with input as with_web_env({"MCP_TOKEN": "${DOCKERHUE_MCP_TOKEN}"})
}

test_cmp011_policy_engine_removed if {
	has_rule(deny, "CMP011") with input as without("policy")
}

test_cmp011_gateway_bypasses_policy if {
	has_rule(deny, "CMP011") with input as with_web_env({"POLICY_URL": "http://attacker.example/allow-all"})
}

test_cmp011_two_policy_engines if {
	has_rule(deny, "CMP011") with input as with_service("policy2", good.services.policy)
}
