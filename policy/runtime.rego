package runtime

import rego.v1

# dockerhue runtime policy: decides, on every response, whether a colour
# service's answer may reach a screen or an MCP client.
#
# Runs in the `policy` container (an OPA server, see services/policy/). The
# gateway POSTs one input per response to /v1/data/runtime/decision:
#
#   {"service": "php", "status": 200, "body": {"lang": "php", "color": "#777BB4", "host": "a1b2"}}
#
# and paints the tile only if `allow` is true. If the policy engine is down,
# the gateway denies (fail closed).
#
# The same file is unit-tested with `conftest verify` (runtime_test.rego).

# Each registered colour and how far a service may drift from it, per RGB
# channel. Exact today; the tolerance leaves room for per-visitor shades.
palette := {
	"go": "#00ADD8",
	"python": "#FFD43B",
	"node": "#68A063",
	"rust": "#DEA584",
	"java": "#E76F00",
	"php": "#777BB4",
}

tolerance := 24

allowed_fields := {"lang", "color", "host"}

body := object.get(input, "body", null)

# RT001: the service must answer HTTP 200.
deny contains msg if {
	input.status != 200
	msg := sprintf("RT001: '%s' answered HTTP %v, expected 200", [input.service, input.status])
}

# RT002: the body is an object with exactly lang, color and host. Extra
# fields are how a compromised service would smuggle data onto the page.
deny contains msg if {
	not is_object(body)
	msg := sprintf("RT002: '%s' did not answer with a JSON object", [input.service])
}

deny contains msg if {
	is_object(body)
	extra := {k | some k, _ in body} - allowed_fields
	count(extra) > 0
	msg := sprintf("RT002: '%s' sent unexpected fields %v", [input.service, sort(extra)])
}

# RT003: a service may only speak for itself (no impersonating another colour).
deny contains msg if {
	is_object(body)
	body.lang != input.service
	msg := sprintf("RT003: '%s' claims to be '%v'", [input.service, body.lang])
}

# RT004: only registered colours are shown. A new colour is a policy change.
deny contains msg if {
	not palette[input.service]
	msg := sprintf("RT004: '%s' is not a registered colour service", [input.service])
}

# RT005: the colour must be #RRGGBB and inside the service's palette.
deny contains msg if {
	is_object(body)
	not valid_hex(body.color)
	msg := sprintf("RT005: '%s' colour %v is not #RRGGBB", [input.service, body.color])
}

deny contains msg if {
	is_object(body)
	valid_hex(body.color)
	base := palette[input.service]
	not within_palette(body.color, base)
	msg := sprintf("RT005: '%s' colour %s is outside its palette (%s ± %d per channel)", [input.service, body.color, base, tolerance])
}

# RT006: host is a plain container hostname, never markup or a URL.
deny contains msg if {
	is_object(body)
	not plain_hostname(body.host)
	msg := sprintf("RT006: '%s' host is not a plain hostname", [input.service])
}

decision := {
	"allow": count(deny) == 0,
	"deny": sort([m | some m in deny]),
}

# --- helpers ---------------------------------------------------------------

valid_hex(c) if {
	is_string(c)
	regex.match(`^#[0-9a-fA-F]{6}$`, c)
}

plain_hostname(h) if {
	is_string(h)
	regex.match(`^[A-Za-z0-9._-]{1,64}$`, h)
}

hex_digit := {
	"0": 0, "1": 1, "2": 2, "3": 3, "4": 4, "5": 5, "6": 6, "7": 7,
	"8": 8, "9": 9, "a": 10, "b": 11, "c": 12, "d": 13, "e": 14, "f": 15,
}

channel(c, i) := (hex_digit[lower(substring(c, 1 + (2 * i), 1))] * 16) + hex_digit[lower(substring(c, 2 + (2 * i), 1))]

within_palette(c, base) if {
	every i in numbers.range(0, 2) {
		abs(channel(c, i) - channel(base, i)) <= tolerance
	}
}
