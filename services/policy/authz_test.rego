package system.authz_test

import rego.v1

import data.system.authz

test_gateway_may_ask_for_the_decision if {
	authz.allow with input as {"method": "POST", "path": ["v1", "data", "runtime", "decision"]}
}

test_health_is_open if {
	authz.allow with input as {"method": "GET", "path": ["health"]}
}

test_cannot_replace_policies if {
	not authz.allow with input as {"method": "PUT", "path": ["v1", "policies", "runtime"]}
}

test_cannot_read_other_data if {
	not authz.allow with input as {"method": "GET", "path": ["v1", "data"]}
}

test_cannot_use_the_query_api if {
	not authz.allow with input as {"method": "POST", "path": ["v1", "query"]}
}
