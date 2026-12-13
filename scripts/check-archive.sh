#!/usr/bin/env bash
# Packages a release archive from the current release build and Tower UI, unpacks it
# outside the checkout and runs the examples from it without cargo on
# PATH. Run from the repo root after building both.
set -euo pipefail
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
scripts/package-release.sh "$WORK/contextos-check" target/release tower/dist
mkdir "$WORK/unpacked"
tar xzf "$WORK/contextos-check.tar.gz" -C "$WORK/unpacked"
cd "$WORK/unpacked/contextos-check"
# Check the development server, client and operator references.
for path in examples/dev-server.sh examples/support-refund/requests/run.json bindings/python/README.md \
    docs/COVERAGE.md integrations/kubernetes-verifier/verifier.py integrations/opa-envoy/demo.py \
    docs/GLOSSARY.md docs/integrations/README.md docs/RELEASE_EVALUATIONS.md docs/WORKLOAD_ATTESTATION.md docs/INCIDENT_EVIDENCE.md; do
  [ -e "$path" ] || { echo "release archive lacks $path" >&2; exit 1; }
done
# Use only the packaged binaries and system tools.
env -u CTX -u CONTEXTOS_BIN PATH="/usr/bin:/bin" ./examples/onboarding/run.sh
env -u CTX -u CONTEXTOS_BIN PATH="/usr/bin:/bin" ./examples/support-refund/check_packs.sh
env -u CTX -u CONTEXTOS_BIN PATH="/usr/bin:/bin" ./examples/evaluation-loop/run.sh
if PATH="/usr/bin:/bin" command -v openssl >/dev/null; then
  env -u CTX -u CONTEXTOS_BIN PATH="/usr/bin:/bin" ./examples/evaluation-loop/run.sh --workload --report "$WORK/drill.json"
  python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r["matches"] == r["provider_calls"] == r["duplicate_claims_detected"] == 1' "$WORK/drill.json"
fi
env -u CTX -u CONTEXTOS_BIN PATH="/usr/bin:/bin" ./examples/shared-guarantees/run.sh
env -u CTX -u CONTEXTOS_BIN PATH="/usr/bin:/bin" ./bin/ctx audit-verify \
    --entries receipts/shared-guarantees/entries.json --keys receipts/shared-guarantees/keys.json >/dev/null
env PATH="/usr/bin:/bin" ./examples/peer-coordination/run.sh
# The local server for your own agent starts from the archive and is reachable.
env PATH="/usr/bin:/bin" ./examples/dev-server.sh > "$WORK/dev-server.log" 2>&1 & DEV=$!
for _ in $(seq 600); do grep -q "is ready" "$WORK/dev-server.log" && break; kill -0 $DEV 2>/dev/null || break; sleep 0.1; done
url="$(sed -n 's/^  export CONTEXTOS_URL=//p' "$WORK/dev-server.log")"
kill -TERM $DEV 2>/dev/null || true; wait $DEV 2>/dev/null || true
[ -n "$url" ] || { cat "$WORK/dev-server.log" >&2; echo "dev-server did not start from the archive" >&2; exit 1; }
