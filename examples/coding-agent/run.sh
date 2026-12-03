#!/usr/bin/env bash
# Coding-agent endpoints: the device in Tower's fleet (enrollment, signed reports, a
# signed policy rollout and the suspend switch), then ten security scenarios through
# the Claude Code hook integration.
set -euo pipefail
cd "$(dirname "$0")/../.."
source examples/binaries.sh
contextos_binaries debug ctx towerd
python3 examples/coding-agent/fleet.py
exec python3 examples/coding-agent/scenarios.py
