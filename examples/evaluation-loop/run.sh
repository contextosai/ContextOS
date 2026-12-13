#!/usr/bin/env bash
# An evaluation platform judges a candidate agent, and its verdicts gate the release.
set -euo pipefail
cd "$(dirname "$0")/../.."
source examples/binaries.sh
if [[ "${1:-}" == "--workload" ]]; then
  contextos_binaries debug contextosd ctx towerd
  shift
  exec python3 examples/evaluation-loop/workload.py "$@"
fi
contextos_binaries debug contextosd ctx
exec python3 examples/evaluation-loop/pilot.py
