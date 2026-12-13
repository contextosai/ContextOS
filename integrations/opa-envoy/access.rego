package contextos.edge

import rego.v1

default allow := false

# This application exposes exactly one route and one capability. ContextOS
# independently evaluates the complete envelope against the admitted run.
allow if {
    http := input.attributes.request.http
    http.method == "POST"
    http.headers["content-type"] == "application/json"
    input.truncated_body == false
    body := input.parsed_body
    body.envelope_version == "contextos.tool_call.v1"
    body.capability_id == "adp_payments.issue_refund"
    regex.match("^[A-Za-z0-9_-]{1,128}$", body.run_id)
    http.headers["contextos-run-id"] == body.run_id
    http.path == sprintf("/v1/runs/%s/tool-calls", [body.run_id])
    # Limits come from the trusted admission service, never the request.
    ceiling := data.approved_limits[body.run_id]
    is_number(ceiling)
    is_number(body.args.amount_minor)
    floor(body.args.amount_minor) == body.args.amount_minor
    body.args.amount_minor <= ceiling
    body.args.amount_minor > 0
    body.args.amount_minor <= 500000
}
