#!/bin/bash
# The managed endpoint under a real systemd: install starts the unit, upgrade restarts
# it, an upgrade that does not come up healthy is rolled back by itself, a killed
# service is restarted, and uninstall stops it (ADR-0012). Run it as root inside a
# throwaway container whose PID 1 is systemd, with a Linux `ctx` build at $CTX, e.g.:
#
#   docker run -d --name cxsd --privileged --cgroupns=host --tmpfs /run --tmpfs /run/lock \
#     -v /sys/fs/cgroup:/sys/fs/cgroup:rw -v "$PWD":/src:ro <debian image with systemd> /sbin/init
#   docker exec -e CTX=/path/to/ctx cxsd bash /src/scripts/endpoint-managed-systemd.sh
#
# Prints one PASSED or FAILED line per check and exits non-zero if any failed.
set -u
[ "$(id -u)" = 0 ] || { echo "run as root in a throwaway container"; exit 2; }
[ "$(cat /proc/1/comm)" = systemd ] || { echo "PID 1 is not systemd"; exit 2; }
CTX=${CTX:?set CTX to a Linux ctx build}
FAILURES=0
pass() { echo "PASSED: $1"; }
fail() { echo "FAILED: $1 -- $2"; FAILURES=$((FAILURES + 1)); }
check() { if eval "$2"; then pass "$1"; else fail "$1" "${3:-}"; fi; }

W=$(mktemp -d); chmod 755 "$W"
cp "$CTX" "$W/ctx-1"; cp "$CTX" "$W/ctx-2"; printf 'x' >> "$W/ctx-2"
printf '#!/bin/sh\nexit 1\n' > "$W/broken"; chmod 755 "$W"/*
export CONTEXTOS_PACKAGE_SEED=$(printf '%064x' 7)
KEY=$("$CTX" endpoint policy key --kid rel --seed-env CONTEXTOS_PACKAGE_SEED | sed -n 's/.*"public_key": *"\([^"]*\)".*/\1/p')
for p in 1:1.0.0 2:1.1.0; do
  "$CTX" endpoint system sign-package --package "$W/ctx-${p%%:*}" --version "${p#*:}" --kid rel > "$W/${p%%:*}.sig"
done
"$CTX" endpoint system sign-package --package "$W/broken" --version 1.2.0 --kid rel > "$W/broken.sig"
id dev >/dev/null 2>&1 || useradd -m dev
su dev -c "mkdir -p ~/app && cd ~/app && git init -q ."
active() { systemctl is-active --quiet contextos-endpoint; }
current() { readlink /usr/local/libexec/contextos/current; }

out=$("$CTX" endpoint system install --package "$W/ctx-1" --signature "$W/1.sig" --package-key "rel=$KEY" --agent-user dev 2>&1)
check "install starts the unit and waits for it to be healthy" 'echo "$out" | grep -q "\"healthy\": true" && active' "$out"
check "the service runs as its own user" '[ "$(ps -o user= -p "$(systemctl show -p MainPID --value contextos-endpoint)")" = contextos-endpoint ]'
check "systemd made the socket directory for the agents' group" '[ "$(stat -c %U:%G:%a /run/contextos)" = contextos-endpoint:contextos-agents:2750 ]'
HOOK=$(sed -n 's/.*"command": *"\([^"]*endpoint hook claude-code[^"]*\)".*/\1/p' /etc/claude-code/managed-settings.json | head -1)
ev='{"hook_event_name":"PreToolUse","session_id":"s1","cwd":"/home/dev/app","tool_name":"Bash","tool_input":{"command":"rm -rf ~/"},"tool_use_id":"t1"}'
out=$(echo "$ev" | su dev -c "$HOOK" 2>&1)
check "the agent's hook is decided by the systemd service" 'echo "$out" | grep -q "\"deny\""' "$out"
out=$("$CTX" endpoint system check 2>&1)
check "check passes, service and state protection included" 'echo "$out" | grep -q "\"healthy\": true" && ! echo "$out" | grep -q "\"skipped\""' "$out"

out=$("$CTX" endpoint system upgrade --package "$W/ctx-2" --signature "$W/2.sig" 2>&1)
check "upgrade restarts the unit on the new version" 'echo "$out" | grep -q "\"upgraded\": true" && active && [ "$(current)" = /usr/local/libexec/contextos/versions/1.1.0 ]' "$out"
out=$("$CTX" endpoint system upgrade --package "$W/broken" --signature "$W/broken.sig" 2>&1)
check "an upgrade that does not come up healthy is rolled back" 'echo "$out" | grep -q "\"rolled_back_to\": \"1.1.0\"" && [ "$(current)" = /usr/local/libexec/contextos/versions/1.1.0 ]' "$out"
for i in $(seq 50); do active && [ -S /run/contextos/endpointd.sock ] && break; sleep 0.2; done
out=$(echo "$ev" | su dev -c "$HOOK" 2>&1)
check "after the rollback the service decides again" 'echo "$out" | grep -q "\"deny\""' "$out"
out=$("$CTX" endpoint system rollback 2>&1)
check "rollback restarts the unit on the previous version" 'echo "$out" | grep -q "\"rolled_back\": true" && active && [ "$(current)" = /usr/local/libexec/contextos/versions/1.0.0 ]' "$out"

kill -9 "$(systemctl show -p MainPID --value contextos-endpoint)"
for i in $(seq 50); do sleep 0.2; active && [ -S /run/contextos/endpointd.sock ] && break; done
check "a killed service is restarted by systemd" 'active'

out=$("$CTX" endpoint system uninstall 2>&1)
check "uninstall stops and disables the unit" '! active && [ ! -e /etc/systemd/system/contextos-endpoint.service ]' "$out"
out=$(echo "$ev" | su dev -c "$CTX endpoint hook claude-code" 2>&1)
check "after uninstall no pin remains" '[ ! -e /etc/contextos/endpoint.json ]'
"$CTX" endpoint system uninstall --purge --no-start >/dev/null 2>&1 || rm -rf /var/lib/contextos

rm -rf "$W"
echo "$FAILURES failed"
[ "$FAILURES" = 0 ]
