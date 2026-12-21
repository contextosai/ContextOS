#!/usr/bin/env bash
# Tower as a real runtime's authority, constraints and approval services: Tower grants
# what its rules cover, attests the controls it enforces, refuses the rest, and an
# operator's revocation stops the next call. Run from the repo root.
set -euo pipefail
cd "$(dirname "$0")/../.."
source examples/binaries.sh
contextos_binaries debug contextosd towerd
export CONTEXTOS_BIN
python3 examples/tower/authority_e2e.py
