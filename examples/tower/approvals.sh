#!/usr/bin/env bash
# Tower as a real runtime's approval service: a refund waits, the finance lead
# approves it in Tower and it goes through; one denied from Slack is refused. Run from the repo
# root.
set -euo pipefail
cd "$(dirname "$0")/../.."
source examples/binaries.sh
contextos_binaries debug contextosd towerd
export CONTEXTOS_BIN
python3 examples/tower/approvals_e2e.py
