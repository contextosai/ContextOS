#!/usr/bin/env bash
# The audit archive: a real gateway seals its audit chain into signed segments,
# `ctx audit-verify-archive` checks a copy offline, and a tampered copy is refused.
# Run from the repo root.
set -euo pipefail
cd "$(dirname "$0")/../.."
source examples/binaries.sh
contextos_binaries debug contextosd ctx
export CONTEXTOS_BIN
python3 examples/audit-archive/e2e.py
