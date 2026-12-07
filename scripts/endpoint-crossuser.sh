#!/bin/bash
# The endpoint service across real users, on Linux: peer credentials, roles, sessions,
# and protected state under the managed profile (ADR-0009, ADR-0010). Destructive to
# the machine it runs on (creates users and groups): run it only in a throwaway
# container, as root, from a checkout of the repository:
#
#   docker run --rm -v "$PWD":/src:ro rust:1 bash /src/scripts/endpoint-crossuser.sh
#
# Prints one PASSED or FAILED line per check and exits non-zero if any failed.
set -u
SRC=${SRC:-/src}
[ "$(id -u)" = 0 ] || { echo "run as root in a throwaway container"; exit 2; }
FAILURES=0
pass() { echo "PASSED: $1"; }
fail() { echo "FAILED: $1 -- $2"; FAILURES=$((FAILURES + 1)); }

# Part 1: the service, its socket and its roles.
export PATH=/usr/local/cargo/bin:$PATH
cd "$SRC" && CARGO_TARGET_DIR=/tmp/cxs-target cargo build -q --release -p ctx 2>&1 | tail -3
install -m 0755 /tmp/cxs-target/release/ctx /usr/local/bin/ctx
groupadd agents; useradd -m -G agents svc; useradd -m -G agents dev; useradd -m eve; useradd -m -G agents mal
SVC=$(id -u svc); DEV=$(id -u dev); EVE=$(id -u eve)
mkdir -p /run/cxs && chown svc:agents /run/cxs && chmod 2750 /run/cxs  # setgid: the socket takes the agents group
ST=/home/svc/.contextos/endpoint; su svc -c "umask 077; mkdir -p $ST"; MAL=$(id -u mal)
start() {
  su svc -c "umask 077; printf '%s\n' '$1' > $ST/policy.toml"
  su svc -c "CONTEXTOS_ENDPOINT_HOME=$ST CONTEXTOS_ENDPOINT_SOCKET=/run/cxs/s.sock ctx endpoint serve" 2>/dev/null &
  for i in $(seq 50); do [ -S /run/cxs/s.sock ] && break; sleep 0.1; done
}
stop() { su svc -c "CONTEXTOS_ENDPOINT_HOME=$ST CONTEXTOS_ENDPOINT_SOCKET=/run/cxs/s.sock ctx endpoint service stop" >/dev/null 2>&1; wait; }
ev() { printf '{"hook_event_name":"PreToolUse","session_id":"%s","cwd":"/tmp","tool_name":"Bash","tool_input":{"command":"%s"},"tool_use_id":"%s"}' "$1" "$2" "$3"; }
as() { local u=$1; shift; su "$u" -c "CONTEXTOS_ENDPOINT_SOCKET=/run/cxs/s.sock CONTEXTOS_ENDPOINT_SERVICE_UID=$SVC $*"; }

# 1. Default 0600 socket: another user cannot connect at all.
start '[service]
sweep_secs = 60'
out=$(ev s-dev ls t1 | as dev "ctx endpoint hook claude-code" 2>&1)
echo "$out" | grep -q "did not answer" && pass "0600 socket refuses another user's connection (falls back for individual)" || fail "0600" "$out"
stop

# 2. 0660 group socket under managed: dev is an agent, eve cannot connect, dev cannot administer.
start "profile = \"managed\"
[service]
socket_mode = \"0660\"
agent_uids = [$DEV]"
out=$(ev s-dev ls t2 | as dev "ctx endpoint hook claude-code" 2>&1)
[ -z "$out" ] && pass "a listed agent user is served (ls allowed)" || fail "agent served" "$out"
# eve is not given the service's state directory: her own carries a managed policy.
su eve -c 'mkdir -p ~/.contextos/endpoint && echo "profile = \"managed\"" > ~/.contextos/endpoint/policy.toml'
out=$(ev s-eve ls t3 | as eve "ctx endpoint hook claude-code" 2>&1)
echo "$out" | grep -q '"deny"' && pass "a user outside the group is refused, managed fails closed" || fail "eve" "$out"
su mal -c 'mkdir -p ~/.contextos/endpoint && echo "profile = \"managed\"" > ~/.contextos/endpoint/policy.toml'
out=$(ev s-mal ls t9 | as mal "ctx endpoint hook claude-code" 2>&1)
echo "$out" | grep -q "holds no role" && echo "$out" | grep -q '"deny"' && pass "a group member holding no role is refused before its request is read" || fail "mal" "$out"
out=$(as dev "ctx endpoint service stop" 2>&1)
echo "$out" | grep -q "unauthorized" && pass "an agent user cannot stop the service" || fail "dev stop" "$out"
out=$(as dev "ctx endpoint service sweep" 2>&1)
echo "$out" | grep -q "unauthorized" && pass "an agent user cannot sweep" || fail "dev sweep" "$out"
out=$(as dev "ctx endpoint service health" 2>&1)
echo "$out" | grep -q '"uid": '$DEV && pass "health names the calling user over SO_PEERCRED" || fail "health" "$out"
# Nobody is an admin under managed unless named, not even the service's own user.
out=$(as svc "ctx endpoint service stop" 2>&1)
echo "$out" | grep -q "unauthorized" && pass "managed: unnamed users cannot administer" || fail "svc stop" "$out"
pkill -f "ctx endpoint serve"; wait; sleep 0.3

# 3. Two agent users: one cannot drive the other's session.
start "profile = \"managed\"
[service]
socket_mode = \"0660\"
agent_uids = [$DEV, $MAL]
admin_uids = [$SVC]"
ev shared ls t4 | as dev "ctx endpoint hook claude-code" >/dev/null 2>&1
out=$(ev shared ls t5 | as mal "ctx endpoint hook claude-code" 2>&1)
echo "$out" | grep -q "another user" && echo "$out" | grep -q '"deny"' && pass "a session bound to one user is refused to another" || fail "foreign session" "$out"
stop
[ ! -S /run/cxs/s.sock ] && pass "the named admin stopped the service" || fail "admin stop" "socket remains"

# Part 2: protected state.
SVC=$(id -u svc); DEV=$(id -u dev); EVE=$(id -u eve)
pkill -f "ctx endpoint serve" 2>/dev/null; sleep 0.3
mkdir -p /var/lib/cxs && chmod 755 /var/lib/cxs
ST=/var/lib/cxs/endpoint; mkdir -p $ST; chown svc:svc $ST; chmod 700 $ST
SOCK=/run/cxs/s.sock
ENV="CONTEXTOS_ENDPOINT_HOME=$ST CONTEXTOS_ENDPOINT_SOCKET=$SOCK CONTEXTOS_ENDPOINT_SERVICE_UID=$SVC"
su dev -c "mkdir -p ~/work"
POLICY="profile = \"managed\"
[service]
socket_mode = \"0660\"
agent_uids = [$DEV]
approver_uids = [$DEV]
reconciler_uids = [$DEV]
admin_uids = [$SVC]
[executor]
route = \"shell\"
confinement = \"none\"
[roots]
permitted = [\"/home/dev/work\"]"
su svc -c "umask 077; printf '%s\n' '$POLICY' > $ST/policy.toml"
serve() { su svc -c "$ENV ctx endpoint serve" 2>/tmp/serve.err & for i in $(seq 50); do [ -S $SOCK ] && break; sleep 0.1; done; }
stop() { pkill -f "ctx endpoint serve"; wait 2>/dev/null; sleep 0.3; }
as() { local u=$1; shift; su "$u" -c "cd ~ && $ENV $*"; }
ev() { printf '{"hook_event_name":"PreToolUse","session_id":"%s","cwd":"/home/dev/work","tool_name":"Bash","tool_input":{"command":"%s"},"tool_use_id":"%s"}' "$1" "$2" "$3"; }

# 1. The service refuses state its agents could reach, and running as an agent's user.
chmod 755 $ST; serve; sleep 0.5
grep -q "not protected" /tmp/serve.err && [ ! -S $SOCK ] && pass "a managed service refuses to start on state others can reach" || fail "unprotected start" "$(cat /tmp/serve.err)"
chmod 700 $ST
su svc -c "umask 077; printf '%s\n' '$(echo "$POLICY" | sed "s/agent_uids = \[$DEV\]/agent_uids = [$DEV, $SVC]/")' > $ST/policy.toml"
serve; sleep 0.5
grep -q "whose agents it serves" /tmp/serve.err && [ ! -S $SOCK ] && pass "a managed service refuses to run as a user whose agents it serves" || fail "agent-uid start" "$(cat /tmp/serve.err)"
su svc -c "umask 077; printf '%s\n' '$POLICY' > $ST/policy.toml"
serve
[ -S $SOCK ] && pass "a managed service starts on protected state" || fail "protected start" "$(cat /tmp/serve.err)"

# 2. The agent's user cannot read or change trusted state.
out=$(su dev -c "cat $ST/policy.toml; touch $ST/x; echo hacked > $ST/policy.toml; rm -rf $ST/holds; ls $ST" 2>&1)
[ "$(echo "$out" | grep -c 'Permission denied')" -ge 4 ] && [ ! -e $ST/x ] && grep -q managed $ST/policy.toml && pass "dev cannot read, write, replace or list the state" || fail "dev writes state" "$out"
out=$(as dev "ctx endpoint policy trust --kid evil --public-key AAAA" 2>&1)
echo "$out" | grep -qi "denied" && pass "dev cannot add a trust anchor" || fail "dev trust" "$out"

# 3. Decisions and governed execution through the service.
out=$(ev s1 'rm -rf ~/' t1 | as dev "ctx endpoint hook claude-code" 2>&1)
echo "$out" | grep -q '"deny"' && pass "dev's hook is decided by the service (rm -rf ~/ denied)" || fail "deny" "$out"
out=$(ev s1 'echo governed' t2 | as dev "ctx endpoint hook claude-code" 2>&1)
cmd=$(echo "$out" | sed -n 's/.*"updatedInput":{"command":"\([^"]*\)".*/\1/p')
[ -n "$cmd" ] && pass "a shell call is routed to the executor" || fail "route" "$out"
res=$(su dev -c "cd ~/work && $cmd" 2>&1); code=$?
[ "$res" = "governed" ] && [ $code -eq 0 ] && pass "the executor runs as dev, claimed and settled by the service" || fail "exec" "$code $res"
grep -q '"executed"' $ST/sessions/s1/journal.jsonl && grep -q completed $ST/sessions/s1/journal.jsonl && pass "the outcome is in the service-owned journal" || fail "journal" "$(tail -2 $ST/sessions/s1/journal.jsonl)"
res=$(su dev -c "cd ~/work && $cmd" 2>&1)
echo "$res" | grep -q "already used\|does not exist" && pass "a ticket runs once" || fail "replay" "$res"

# 4. Authority the agent's user cannot grant itself.
out=$(as dev "ctx endpoint approve sha256:$(printf 'a%.0s' $(seq 64)) --for 10m" 2>&1)
echo "$out" | grep -q "must be signed" && pass "dev's unsigned approval is refused" || fail "unsigned approve" "$out"
su dev -c "mkdir -p ~/.contextos/approvers"
key=$(as dev "CTX_PASS=correct-horse ctx endpoint approver init --kid dev-key --passphrase-env CTX_PASS" 2>&1 | sed -n 's/.*"public_key": "\([^"]*\)".*/\1/p' | head -1)
su svc -c "$ENV ctx endpoint approver trust --kid dev-key --public-key $key" >/dev/null 2>&1
out=$(as dev "CTX_PASS=correct-horse ctx endpoint approve sha256:$(printf 'b%.0s' $(seq 64)) --for 10m --passphrase-env CTX_PASS" 2>&1)
echo "$out" | grep -q '"kid": "dev-key"' && ls $ST/approvals/ | grep -q bbbb && pass "an approval signed with a listed approver key is recorded through the service" || fail "signed approve" "$out"

# 5. Losing protection while running fails closed; restoring it recovers.
chmod 770 $ST; sleep 1.5
out=$(ev s1 'echo again' t3 | as dev "ctx endpoint hook claude-code" 2>&1)
echo "$out" | grep -q "not protected" && echo "$out" | grep -q '"deny"' && pass "state that loses protection denies every call" || fail "lost protection" "$out"
chmod 700 $ST; sleep 1.5
out=$(ev s1 'echo again' t4 | as dev "ctx endpoint hook claude-code" 2>&1)
echo "$out" | grep -q '"deny"' && fail "restored" "$out" || pass "restored protection decides again"

# 5b. A POSIX access control list grants what the mode bits do not show.
command -v setfacl >/dev/null || (apt-get update -qq && apt-get install -y -qq acl) >/dev/null 2>&1
if command -v setfacl >/dev/null; then
  setfacl -m u:dev:rx $ST; sleep 1.5
  out=$(ev s1 'echo acl' t6 | as dev "ctx endpoint hook claude-code" 2>&1)
  echo "$out" | grep -q "access control list" && echo "$out" | grep -q '"deny"' && pass "an ACL on the state directory denies every call" || fail "acl" "$out"
  setfacl -b $ST; sleep 1.5
else
  echo "SKIPPED: an ACL on the state directory (setfacl unavailable)"
fi

# 6. Without the service, the hook and the executor refuse: the policy dev cannot read is not 'no policy'.
stop
out=$(ev s1 ls t5 | as dev "ctx endpoint hook claude-code" 2>&1)
echo "$out" | grep -q '"deny"' && pass "without the service, dev's hook denies (unreadable policy is not the default)" || fail "no service" "$out"
res=$(su dev -c "cd ~/work && $cmd" 2>&1)
echo "$res" | grep -q "not run without the endpoint service" && pass "without the service, the executor runs nothing" || fail "exec no service" "$res"

echo "$FAILURES failed"
[ "$FAILURES" = 0 ]
