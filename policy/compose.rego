package compose

import rego.v1

# dockerhue runtime policy for compose.yaml: how containers are allowed to run.
# Dockerfile rules (package main) decide what may be built; these decide what
# a built image may do once it is running.
#
#   conftest test --namespace compose --policy policy compose.yaml

services := object.get(input, "services", {})

# Rule 1: only the gateway is reachable from outside the compose network.
deny contains msg if {
	some name, svc in services
	name != "web"
	count(object.get(svc, "ports", [])) > 0
	msg := sprintf("CMP001: service '%s' publishes ports; only 'web' may be reachable from the host", [name])
}

# Rule 2: no host namespaces, no privileged mode.
deny contains msg if {
	some name, svc in services
	object.get(svc, "privileged", false) == true
	msg := sprintf("CMP002: service '%s' runs privileged", [name])
}

deny contains msg if {
	some name, svc in services
	some key, label in {"network_mode": "network", "pid": "PID", "ipc": "IPC"}
	object.get(svc, key, "") == "host"
	msg := sprintf("CMP002: service '%s' shares the host %s namespace (%s: host)", [name, label, key])
}

# Rule 3: no host filesystem access, and never the Docker socket.
host_source(v) := src if {
	is_string(v)
	src := split(v, ":")[0]
}

host_source(v) := v.source if {
	is_object(v)
	v.type == "bind"
}

deny contains msg if {
	some name, svc in services
	some v in object.get(svc, "volumes", [])
	src := host_source(v)
	contains(src, "docker.sock")
	msg := sprintf("CMP003: service '%s' mounts the Docker socket; that is root on the host", [name])
}

deny contains msg if {
	some name, svc in services
	some v in object.get(svc, "volumes", [])
	src := host_source(v)
	not contains(src, "docker.sock")
	regex.match(`^(/|\./|\.\./|~)`, src)
	msg := sprintf("CMP003: service '%s' bind-mounts host path '%s'", [name, src])
}

# Rule 4: root filesystem is read-only (writable scratch space via tmpfs only).
deny contains msg if {
	some name, svc in services
	object.get(svc, "read_only", false) != true
	msg := sprintf("CMP004: service '%s' must set read_only: true", [name])
}

# Rule 5: drop every Linux capability and add none back.
deny contains msg if {
	some name, svc in services
	not "ALL" in object.get(svc, "cap_drop", [])
	msg := sprintf("CMP005: service '%s' must set cap_drop: [ALL]", [name])
}

deny contains msg if {
	some name, svc in services
	count(object.get(svc, "cap_add", [])) > 0
	msg := sprintf("CMP005: service '%s' adds capabilities %v", [name, svc.cap_add])
}

# Rule 6: processes cannot gain privileges (setuid binaries, file capabilities).
deny contains msg if {
	some name, svc in services
	not "no-new-privileges:true" in object.get(svc, "security_opt", [])
	msg := sprintf("CMP006: service '%s' must set security_opt: [no-new-privileges:true]", [name])
}

# Rule 7: every container has a memory ceiling and a process ceiling.
has_memory_limit(svc) if svc.mem_limit

has_memory_limit(svc) if svc.deploy.resources.limits.memory

deny contains msg if {
	some name, svc in services
	not has_memory_limit(svc)
	msg := sprintf("CMP007: service '%s' has no memory limit (mem_limit)", [name])
}

deny contains msg if {
	some name, svc in services
	not svc.pids_limit
	msg := sprintf("CMP007: service '%s' has no pids_limit", [name])
}

# Every service declares its role with a `dockerhue.role` label, so rules can
# tell colour services from infrastructure. Labels may be a map or a list.
label(svc, key) := v if {
	labels := object.get(svc, "labels", {})
	is_object(labels)
	v := labels[key]
}

label(svc, key) := v if {
	labels := object.get(svc, "labels", [])
	is_array(labels)
	some l in labels
	startswith(l, sprintf("%s=", [key]))
	v := substring(l, count(key) + 1, -1)
}

roles := {"colour", "gateway", "policy"}

role(name) := label(services[name], "dockerhue.role")

# Rule 9: every service has a known role.
deny contains msg if {
	some name, _ in services
	not role(name)
	msg := sprintf("CMP009: service '%s' has no dockerhue.role label (one of %v)", [name, sort([r | some r in roles])])
}

deny contains msg if {
	some name, _ in services
	r := role(name)
	not r in roles
	msg := sprintf("CMP009: service '%s' has unknown dockerhue.role '%s'", [name, r])
}

# Rule 8: the gateway's HUE_SERVICES list and the colour services must agree,
# so a new colour can't be built but silently left off the page (or vice versa).
colour_services := {name | some name, _ in services; role(name) == "colour"}

web_env := object.get(object.get(services, "web", {}), "environment", {})

hue_services := {trim_space(s) |
	is_object(web_env)
	some s in split(web_env.HUE_SERVICES, ",")
}

deny contains msg if {
	some name in colour_services
	not name in hue_services
	msg := sprintf("CMP008: service '%s' is built but missing from web's HUE_SERVICES", [name])
}

deny contains msg if {
	some name in hue_services
	not name in colour_services
	msg := sprintf("CMP008: HUE_SERVICES lists '%s', which is not a colour service in compose.yaml", [name])
}

# Rule 10: secrets are never written into compose.yaml. A secret-looking
# variable must be empty or come from the environment / .env via ${...}.
secret_name(name) if regex.match(`(?i)(password|passwd|secret|token|api_?key|private_?key|credential)`, name)

env_pairs(svc) := {[k, v] | some k, v in object.get(svc, "environment", {})} if is_object(object.get(svc, "environment", {}))

env_pairs(svc) := {[split(e, "=")[0], substring(e, count(split(e, "=")[0]) + 1, -1)] |
	some e in svc.environment
	contains(e, "=")
} if is_array(object.get(svc, "environment", {}))

deny contains msg if {
	some name, svc in services
	some pair in env_pairs(svc)
	secret_name(pair[0])
	value := sprintf("%v", [pair[1]])
	value != ""
	not regex.match(`^\$\{[A-Za-z_][A-Za-z0-9_]*(:?-[^}]*)?\}$`, value)
	msg := sprintf("CMP010: service '%s' hardcodes %s; use ${%s} and keep the value in .env", [name, pair[0], pair[0]])
}

# Rule 11: the runtime policy engine can't be dropped or bypassed. There is
# exactly one `policy` service, and the gateway's POLICY_URL points at it.
policy_services := {name | some name, _ in services; role(name) == "policy"}

deny contains "CMP011: no service with dockerhue.role=policy; the gateway must have a runtime policy engine" if {
	count(policy_services) == 0
}

deny contains msg if {
	count(policy_services) > 1
	msg := sprintf("CMP011: more than one policy service %v; the gateway must have exactly one", [sort([n | some n in policy_services])])
}

deny contains msg if {
	some p in policy_services
	url := object.get(web_env, "POLICY_URL", "")
	not startswith(url, sprintf("http://%s:8080/", [p]))
	msg := sprintf("CMP011: web's POLICY_URL '%s' does not point at the policy service '%s'", [url, p])
}
