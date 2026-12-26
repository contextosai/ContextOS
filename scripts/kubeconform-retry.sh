#!/usr/bin/env bash
# Validates the manifests on stdin with kubeconform, passing on any arguments. Schemas
# are downloaded once into a cache and shared by later calls. A failed schema download
# is retried; an invalid manifest fails at once. KUBECONFORM names the binary.
set -euo pipefail
cache="${KUBECONFORM_CACHE:-${RUNNER_TEMP:-${TMPDIR:-/tmp}}/kubeconform-schemas}"
mkdir -p "$cache"
manifests="$(cat)"
delay="${KUBECONFORM_RETRY_SECONDS:-10}"
for attempt in 1 2 3 4 5; do
  status=0
  output="$("${KUBECONFORM:-./kubeconform}" -cache "$cache" "$@" <<<"$manifests" 2>&1)" || status=$?
  printf '%s\n' "$output"
  [ "$status" -ne 0 ] || exit 0
  # Retry only when every reported failure is a download, never an invalid resource.
  if ! grep -q 'failed downloading schema' <<<"$output" || ! grep -q 'Invalid: 0,' <<<"$output"; then exit "$status"; fi
  [ "$attempt" -eq 5 ] || { echo "schema download failed; attempt $((attempt + 1)) of 5 in ${delay} s" >&2; sleep "$delay"; }
done
exit "$status"
