#!/bin/bash
# A managed endpoint installed system-wide from a signed package, on Linux: install,
# the pin against an agent that sets its own environment, check, upgrade, rollback,
# tampering and uninstall (ADR-0012). Destructive to the machine it runs on (creates
# users, writes /etc, /var/lib, /usr/local): run it only in a throwaway container, as
# root, from a checkout of the repository:
#
#   docker run --rm -v "$PWD":/src:ro rust:1 bash /src/scripts/endpoint-managed-install.sh
#
# The container has no systemd, so the service is started the way the unit starts it
# and `--no-start` is passed; the service manager steps are not exercised here.
# Prints one PASSED or FAILED line per check and exits non-zero if any failed.
set -u
SRC=${SRC:-/src}
[ "$(id -u)" = 0 ] || { echo "run as root in a throwaway container"; exit 2; }
FAILURES=0
pass() { echo "PASSED: $1"; }
fail() { echo "FAILED: $1 -- $2"; FAILURES=$((FAILURES + 1)); }
check() { if eval "$2"; then pass "$1"; else fail "$1" "${3:-}"; fi; }

export PATH=/usr/local/cargo/bin:$PATH
if [ -z "${CTX:-}" ]; then
  (cd "$SRC" && CARGO_TARGET_DIR=/tmp/mi-target cargo build -q --release -p ctx 2>&1 | tail -3)
  CTX=/tmp/mi-target/release/ctx
fi
W=$(mktemp -d); chmod 755 "$W"
cp "$CTX" "$W/ctx-1"; cp "$CTX" "$W/ctx-2"; printf 'x' >> "$W/ctx-2"; chmod 755 "$W"/ctx-*
export CONTEXTOS_PACKAGE_SEED=$(printf '%064x' 7)
KEY=$("$CTX" endpoint policy key --kid rel --seed-env CONTEXTOS_PACKAGE_SEED | sed -n 's/.*"public_key": *"\([^"]*\)".*/\1/p')
"$CTX" endpoint system sign-package --package "$W/ctx-1" --version 1.0.0 --kid rel > "$W/1.sig"
"$CTX" endpoint system sign-package --package "$W/ctx-2" --version 1.1.0 --kid rel > "$W/2.sig"
CONTEXTOS_PACKAGE_SEED=$(printf '%064x' 9) "$CTX" endpoint system sign-package --package "$W/ctx-2" --version 1.2.0 --kid rel > "$W/forged.sig"

useradd -m dev
DEV=$(id -u dev)
su dev -c "mkdir -p ~/app && cd ~/app && git init -q . && echo SECRET=1 > .env.production"
mkdir -p /etc/claude-code && echo '{"permissions":{"deny":["Read(./.env)"]}}' > /etc/claude-code/managed-settings.json

# 1. Install.
out=$("$CTX" endpoint system install --package "$W/ctx-2" --signature "$W/1.sig" --package-key "rel=$KEY" --agent-user dev --no-start 2>&1)
check "a package whose digest does not match its signature is refused" 'echo "$out" | grep -q "digest does not match"' "$out"
check "a refused install leaves no pin" '[ ! -e /etc/contextos/endpoint.json ]'
out=$("$CTX" endpoint system install --package "$W/ctx-1" --signature "$W/1.sig" --package-key "rel=$KEY" --agent-user dev --no-start 2>&1)
check "install from a signed package" 'echo "$out" | grep -q "\"installed\": \"1.0.0\""' "$out"
SVC=$(id -u contextos-endpoint)
check "the service user was created" '[ -n "$SVC" ] && [ "$SVC" != "$DEV" ]'
check "the agent user joined the agents group" 'id -nG dev | grep -qw contextos-agents'
check "the pin is root's, 0644" '[ "$(stat -c %U:%a /etc/contextos/endpoint.json)" = root:644 ]'
check "the state is the service's, 0700" '[ "$(stat -c %U:%a /var/lib/contextos/endpoint)" = contextos-endpoint:700 ]'
check "the policy is the default managed one" 'grep -q "profile = \"managed\"" /var/lib/contextos/endpoint/policy.toml && grep -q "agent_uids = \[$DEV\]" /var/lib/contextos/endpoint/policy.toml'
check "the executable is root's and not writable by others" '[ "$(stat -c %U:%a /usr/local/libexec/contextos/versions/1.0.0/ctx)" = root:755 ]'
check "the systemd unit runs the pinned executable as the service user" 'grep -qx "User=contextos-endpoint" /etc/systemd/system/contextos-endpoint.service && grep -qx "ExecStart=/usr/local/libexec/contextos/current/ctx endpoint serve" /etc/systemd/system/contextos-endpoint.service'
HOOK=$(sed -n 's/.*"command": *"\([^"]*endpoint hook claude-code[^"]*\)".*/\1/p' /etc/claude-code/managed-settings.json | head -1)
check "the managed hook pins state, socket and service user" 'echo "$HOOK" | grep -q "CONTEXTOS_ENDPOINT_SERVICE_UID=$SVC" && echo "$HOOK" | grep -q "CONTEXTOS_ENDPOINT_SOCKET=/run/contextos/endpointd.sock"' "$HOOK"
check "other managed settings are kept" 'grep -q "Read(./.env)" /etc/claude-code/managed-settings.json && grep -q "\"allowManagedHooksOnly\": true" /etc/claude-code/managed-settings.json'
if command -v systemd-analyze >/dev/null; then
  out=$(systemd-analyze verify /etc/systemd/system/contextos-endpoint.service 2>&1)
  check "systemd-analyze accepts the unit" '[ -z "$(echo "$out" | grep -v "^$")" ]' "$out"
else
  echo "SKIPPED: systemd-analyze is not installed (unit not verified by systemd)"
fi

# 2. The service, started as its unit starts it.
serve() {
  su contextos-endpoint -s /bin/sh -c "umask 077; CONTEXTOS_ENDPOINT_HOME=/var/lib/contextos/endpoint CONTEXTOS_ENDPOINT_SOCKET=/run/contextos/endpointd.sock /usr/local/libexec/contextos/current/ctx endpoint serve" 2>/dev/null &
  for i in $(seq 100); do [ -S /run/contextos/endpointd.sock ] && break; sleep 0.1; done
}
stop() { pkill -f "ctx endpoint serve"; for i in $(seq 50); do pgrep -f "ctx endpoint serve" >/dev/null || break; sleep 0.1; done; rm -f /run/contextos/endpointd.sock; }
serve
ev() { printf '{"hook_event_name":"PreToolUse","session_id":"s%s","cwd":"/home/dev/app","tool_name":"Bash","tool_input":{"command":"%s"},"tool_use_id":"t%s"}' "$RANDOM" "$1" "$RANDOM"; }
as_dev() { su dev -c "$1"; }
out=$(ev 'rm -rf ~/' | as_dev "$HOOK" 2>&1)
check "the pinned hook is decided by the service (rm -rf ~/ denied)" 'echo "$out" | grep -q "\"deny\""' "$out"
out=$(ev 'ls' | as_dev "$HOOK" 2>&1)
check "an ordinary call is allowed" '! echo "$out" | grep -q "\"deny\""' "$out"

# 3. The agent points the hook elsewhere: the pin wins.
as_dev "mkdir -p ~/fake && printf 'mode = \"shadow\"\n' > ~/fake/policy.toml"
out=$(ev 'rm -rf ~/' | as_dev "CONTEXTOS_ENDPOINT_HOME=/home/dev/fake HOME=/home/dev/fake /usr/local/libexec/contextos/current/ctx endpoint hook claude-code" 2>&1)
check "an agent's own state directory is ignored" 'echo "$out" | grep -q "\"deny\""' "$out"
as_dev "perl -MIO::Socket::UNIX -e 'IO::Socket::UNIX->new(Local => \$ARGV[0], Listen => 1) or die; sleep 20' /home/dev/fake/s.sock" &
FAKE=$!
for i in $(seq 50); do [ -S /home/dev/fake/s.sock ] && break; sleep 0.1; done
out=$(ev 'rm -rf ~/' | as_dev "CONTEXTOS_ENDPOINT_SOCKET=/home/dev/fake/s.sock CONTEXTOS_ENDPOINT_SERVICE_UID=$DEV /usr/local/libexec/contextos/current/ctx endpoint hook claude-code" 2>&1)
check "an agent's own socket is ignored" 'echo "$out" | grep -q "\"deny\""' "$out"
kill $FAKE 2>/dev/null; pkill -u dev perl
out=$(as_dev "CONTEXTOS_ENDPOINT_HOME=/home/dev/fake /usr/local/libexec/contextos/current/ctx endpoint status" 2>&1)
check "status reports the pin" 'echo "$out" | grep -q "\"pinned\": true"' "$out"

# 4. Without the service a pinned hook refuses, whatever the environment says.
stop
out=$(ev 'ls' | as_dev "CONTEXTOS_ENDPOINT_HOME=/home/dev/fake /usr/local/libexec/contextos/current/ctx endpoint hook claude-code --wait 2" 2>&1)
check "without the service the pinned hook refuses every call" 'echo "$out" | grep -q "\"deny\""' "$out"

# 5. A pin someone else could change refuses everything.
chmod 666 /etc/contextos/endpoint.json
serve
out=$(ev 'ls' | as_dev "$HOOK" 2>&1)
check "a pin others could change refuses every call" 'echo "$out" | grep -q "not trusted"' "$out"
chmod 644 /etc/contextos/endpoint.json

# 6. Check, upgrade, rollback.
stop
out=$("$CTX" endpoint system check --no-start 2>&1)
check "check passes on the installation" 'echo "$out" | grep -q "\"healthy\": true"' "$out"
LEDGER=$(sha256sum /var/lib/contextos/endpoint/policy.toml)
out=$("$CTX" endpoint system upgrade --package "$W/ctx-2" --signature "$W/forged.sig" --no-start 2>&1)
check "an upgrade signed by another key is refused" 'echo "$out" | grep -q "does not verify"' "$out"
out=$("$CTX" endpoint system upgrade --package "$W/ctx-2" --signature "$W/2.sig" --no-start 2>&1)
check "upgrade to a newer signed package" 'echo "$out" | grep -q "\"upgraded\": true" && [ "$(readlink /usr/local/libexec/contextos/current)" = /usr/local/libexec/contextos/versions/1.1.0 ]' "$out"
check "upgrade keeps the policy" '[ "$(sha256sum /var/lib/contextos/endpoint/policy.toml)" = "$LEDGER" ]'
serve
out=$(ev 'rm -rf ~/' | as_dev "$HOOK" 2>&1)
check "the upgraded service decides" 'echo "$out" | grep -q "\"deny\""' "$out"
stop
out=$("$CTX" endpoint system rollback --no-start 2>&1)
check "rollback to the previous version" 'echo "$out" | grep -q "\"rolled_back\": true" && [ "$(readlink /usr/local/libexec/contextos/current)" = /usr/local/libexec/contextos/versions/1.0.0 ]' "$out"
printf 'x' >> /usr/local/libexec/contextos/versions/1.0.0/ctx
out=$("$CTX" endpoint system check --no-start 2>&1)
check "check finds a changed executable" 'echo "$out" | grep -q "changed since it was installed"' "$out"
cp "$W/ctx-1" /usr/local/libexec/contextos/versions/1.0.0/ctx

# 7. Uninstall keeps the state and other managed settings; reinstall keeps the policy.
su contextos-endpoint -s /bin/sh -c "printf '# kept\n' >> /var/lib/contextos/endpoint/policy.toml"
out=$("$CTX" endpoint system uninstall --no-start 2>&1)
check "uninstall" 'echo "$out" | grep -q "\"uninstalled\": true"' "$out"
check "uninstall removes the pin, unit and versions" '[ ! -e /etc/contextos/endpoint.json ] && [ ! -e /etc/systemd/system/contextos-endpoint.service ] && [ ! -e /usr/local/libexec/contextos/versions ]'
check "uninstall keeps other managed settings and drops ours" 'grep -q "Read(./.env)" /etc/claude-code/managed-settings.json && ! grep -q "endpoint hook" /etc/claude-code/managed-settings.json && ! grep -q allowManagedHooksOnly /etc/claude-code/managed-settings.json'
check "uninstall keeps the state" 'grep -q "# kept" /var/lib/contextos/endpoint/policy.toml'
out=$("$CTX" endpoint system install --package "$W/ctx-1" --signature "$W/1.sig" --package-key "rel=$KEY" --agent-user dev --no-start 2>&1)
check "reinstall keeps the policy it finds" 'echo "$out" | grep -q "kept the installed policy" && grep -q "# kept" /var/lib/contextos/endpoint/policy.toml' "$out"
out=$("$CTX" endpoint system uninstall --purge --no-start 2>&1)
check "uninstall --purge removes the state" '[ ! -e /var/lib/contextos/endpoint ]' "$out"

rm -rf "$W"
echo "$FAILURES failed"
[ "$FAILURES" = 0 ]
