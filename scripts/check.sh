#!/usr/bin/env bash
# The full pre-commit gate: formatting, lint, every test suite, the Tower UI, both HTTP
# clients end to end, the examples (including Tower over a live runtime) and a release
# archive run on its own. Each step stops the script on failure.
set -euo pipefail
cd "$(dirname "$0")/.."
step() { echo "== $1"; }
fail() { echo "FAILED: $1"; exit 1; }

check_example() {
    local output
    # Wait for the producer and check its exit status before checking the marker.
    # Piping into grep -q can hide failure or terminate a successful producer early.
    if ! output=$(bash "$1" 2>&1); then
        printf '%s\n' "$output" >&2
        return 1
    fi
    if [[ "$output" != *"$2"* ]]; then
        printf '%s\nMissing expected output: %s\n' "$output" "$2" >&2
        return 1
    fi
}

step script-tests; python3 -m unittest discover -s scripts -p 'test_*.py' || fail "script tests"
step properties; python3 scripts/check_properties.py                    || fail "property catalog"
step fmt;     cargo fmt --all --check                                   || fail fmt
step clippy;  cargo clippy --workspace --all-targets -- -D warnings     || fail clippy
# The OTLP integration test observes INFO request spans, independently of shell logging preferences.
step tests;   RUST_LOG=info cargo test -q --workspace                    || fail tests
step build;   cargo build --release -q -p contextosd -p ctx -p towerd   || fail build
# Each crate builds on its own, and contextosd without its optional features (as towerd uses it).
step features; cargo check -q -p towerd && cargo check -q -p contextosd --no-default-features || fail "standalone builds"
# The fuzz targets are a workspace of their own, so nothing above builds them.
step fuzz-build; RUSTFLAGS="--cfg fuzzing" cargo check -q --locked --manifest-path fuzz/Cargo.toml || fail "fuzz targets"
step tower;   (cd tower && npm ci --no-audit --no-fund -s && npm run -s build >/dev/null && npm test -s >/dev/null) || fail "tower console"
step python;  PYTHONPATH=bindings/python python3 bindings/python/tests/test_client.py >/dev/null \
    && PYTHONPATH=bindings/python python3 -m unittest -q bindings/python/tests/test_replay.py bindings/python/tests/test_envelope.py 2>/dev/null || fail "python client"
step node;    node bindings/node/test_client.mjs >/dev/null             || fail "node client"
step quickstart; bash examples/support-refund/run.sh >/dev/null 2>&1    || fail quickstart
step packs; check_example examples/support-refund/check_packs.sh "example packs checked" || fail "example packs"
step shared-guarantees; check_example examples/shared-guarantees/run.sh "Offline audit verification:" || fail "shared guarantees"
step agent-loop; check_example examples/agent-loop/run.sh "run completed" || fail "agent loop"
step peer-coordination; check_example examples/peer-coordination/run.sh "peer coordination complete" || fail "peer coordination"
step compensation; check_example examples/compensation/run.sh "saga compensated" || fail "compensation"
step outcome-witness; check_example examples/outcome-witness/run.sh "outcome witnessed" || fail "outcome witness"
step evaluation-loop; check_example examples/evaluation-loop/run.sh "evaluation loop complete" || fail "evaluation loop"
step row-lock; check_example examples/why-not-a-row-lock/run.sh "row lock comparison complete" || fail "row lock comparison"
step metering;   bash examples/metering-proxy/run.sh >/dev/null 2>&1   || fail "metering proxy"
step relay;      bash examples/approval-relay/run.sh >/dev/null 2>&1 || fail "approval relay"
step screening;  python3 -m unittest discover -s examples/result-screening -p 'test_*.py' >/dev/null 2>&1 || fail "result screener"
step replay; check_example examples/replay/run.sh "replay report written" || fail "replay"
step replay-refunds; check_example examples/replay-refunds/run.sh "refund replay report written" || fail "refund replay"
step failure-lab; check_example examples/failure-lab/check.sh "failure lab story matches the runtime" || fail "failure lab drifted"
step coding-agent; check_example examples/coding-agent/run.sh "coding-agent scenarios passed" || fail "coding agent"
step consequential-tools; check_example examples/consequential-tools/run.sh "consequential-tools report written" || fail "consequential tools"
step tower-e2e;  check_example examples/tower/run.sh "tower sees the fleet" || fail "tower example"
step tower-approvals; check_example examples/tower/approvals.sh "tower approvals work end to end" || fail "tower approvals"
step tower-authority; check_example examples/tower/authority.sh "tower authority works end to end" || fail "tower authority"
step audit-archive; check_example examples/audit-archive/run.sh "audit archive works end to end" || fail "audit archive"
if [ -n "${CONTEXTOS_DRILL_DATABASE_URL:-}" ]; then
    step postgres-drill; check_example examples/postgres-drill/run.sh "No violations:" || fail "postgres drill"
fi
if [ -n "${CONTEXTOS_KEYCLOAK_E2E:-}" ]; then
    # Starts Keycloak in Docker (or uses KEYCLOAK_URL); CI runs it on every change.
    step keycloak; check_example examples/keycloak/run.sh "keycloak delegation bound" || fail "keycloak example"
fi
step archive;    check_example scripts/check-archive.sh "Offline audit verification:" || fail "release archive"
echo "ALL CHECKS PASSED"
