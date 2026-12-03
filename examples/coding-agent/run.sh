#!/usr/bin/env bash
# Ten coding-agent security scenarios through the Claude Code hook integration.
set -euo pipefail
cd "$(dirname "$0")/../.."
source examples/binaries.sh
contextos_binaries debug ctx
exec python3 examples/coding-agent/scenarios.py
