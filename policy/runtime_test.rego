package runtime_test

import rego.v1

import data.runtime

good := {"service": "php", "status": 200, "body": {"lang": "php", "color": "#777BB4", "host": "a1b2c3"}}

with_body(patch) := object.union(good, {"body": object.union(good.body, patch)})

has_rule(decision, id) if {
	some m in decision.deny
	startswith(m, id)
}

test_allows_a_registered_colour if {
	d := runtime.decision with input as good
	d.allow
	count(d.deny) == 0
}

test_allows_a_shade_inside_the_tolerance if {
	runtime.decision.allow with input as with_body({"color": "#8080C0"})
}

test_rt001_non_200 if {
	has_rule(runtime.decision, "RT001") with input as object.union(good, {"status": 500})
}

test_rt002_not_an_object if {
	has_rule(runtime.decision, "RT002") with input as object.union(good, {"body": [1, 2]})
}

test_rt002_extra_fields if {
	has_rule(runtime.decision, "RT002") with input as with_body({"env": {"AWS_SECRET_ACCESS_KEY": "x"}})
}

test_rt003_impersonation if {
	has_rule(runtime.decision, "RT003") with input as with_body({"lang": "java"})
}

test_rt004_unregistered_service if {
	d := runtime.decision with input as {"service": "cobol", "status": 200, "body": {"lang": "cobol", "color": "#123456", "host": "h"}}
	has_rule(d, "RT004")
	not d.allow
}

test_rt005_not_hex if {
	has_rule(runtime.decision, "RT005") with input as with_body({"color": "red"})
}

test_rt005_css_injection_is_not_hex if {
	has_rule(runtime.decision, "RT005") with input as with_body({"color": "#fff;background:url(x)"})
}

test_rt005_off_palette if {
	d := runtime.decision with input as with_body({"color": "#FF00FF"})
	has_rule(d, "RT005")
	not d.allow
}

test_rt006_markup_in_host if {
	has_rule(runtime.decision, "RT006") with input as with_body({"host": "<img src=x onerror=alert(1)>"})
}

# Drift guard: the runtime palette and the build gate's registered languages
# must name the same colours, so a colour can't be buildable but never shown.
test_palette_matches_registered_languages if {
	colours := {k | some k, _ in runtime.palette}
	colours == data.main.registered_languages - {"gateway", "policy"}
}
