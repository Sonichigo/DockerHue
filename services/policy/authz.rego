package system.authz

import rego.v1

# OPA's own API is locked down: the gateway may ask for the runtime decision,
# and nothing else. No reading other data, no pushing or deleting policies,
# no query API, even from inside the compose network.
#
# Loaded by the OPA server started with --authorization=basic.

default allow := false

allow if {
	input.method == "POST"
	input.path == ["v1", "data", "runtime", "decision"]
}

allow if {
	input.method == "GET"
	input.path == ["health"]
}
