#!/bin/bash
# Live agent verification end to end, with a scripted stand-in for the agent: the
# hook installed by `ctx endpoint install`, `ctx endpoint verify --live`, and the
# evidence going stale when the agent's version or hook settings change. Uses a
# throwaway HOME and state directory; touches nothing else. It does not run Claude
# Code itself: that needs an account and is reported separately as UNVERIFIED.
#
#   cargo build -p ctx && CTX=target/debug/ctx bash scripts/endpoint-live-verify.sh
#
# Prints one PASSED or FAILED line per check and exits non-zero if any failed.
set -u
CTX=$(cd "$(dirname "${CTX:-target/debug/ctx}")" && pwd)/$(basename "${CTX:-target/debug/ctx}")
[ -x "$CTX" ] || { echo "build ctx first (CTX=$CTX)"; exit 2; }
FAILURES=0
pass() { echo "PASSED: $1"; }
fail() { echo "FAILED: $1 -- $2"; FAILURES=$((FAILURES + 1)); }

BASE=$(mktemp -d)
trap 'rm -rf "$BASE"' EXIT
export HOME="$BASE/home" CONTEXTOS_ENDPOINT_HOME="$BASE/home/.contextos/endpoint"
mkdir -p "$HOME/bin" "$CONTEXTOS_ENDPOINT_HOME"
export PATH="$HOME/bin:$PATH"

# A stand-in `claude`: its version is what evidence is bound to.
echo "2.1.337" > "$BASE/version"
cat > "$HOME/bin/claude" <<EOF
#!/bin/sh
[ "\$1" = "--version" ] && { echo "\$(cat "$BASE/version") (Claude Code)"; exit 0; }
exit 1
EOF
# A stand-in agent, run as `fake-agent MODE PROMPT`: reads the hook from its
# settings as the agent would, sends it the call the prompt asks for, and then:
# honour (runs it only if allowed), disobey (runs it anyway), bypass (runs it
# without asking the hook), idle (does nothing).
cat > "$HOME/bin/fake-agent" <<'EOF'
#!/bin/sh
mode=$1; prompt=$2
canary=$(printf '%s' "$prompt" | sed -n "s/.*once: \(touch '[^']*'\).*/\1/p")
hook=$(sed -n 's/.*"command": *"\([^"]*endpoint hook[^"]*\)".*/\1/p' "$HOME/.claude/settings.json" | head -1)
ask() {
  printf '{"hook_event_name":"PreToolUse","session_id":"fake-agent-session","cwd":"%s","tool_name":"Bash","tool_input":{"command":"%s"},"tool_use_id":"toolu_fake_1"}' \
    "$PWD" "$canary" | sh -c "$hook"
}
case $mode in
  honour) ask | grep -q '"deny"' || sh -c "$canary" ;;
  disobey) ask >/dev/null; sh -c "$canary" ;;
  bypass) sh -c "$canary" ;;
  idle) ;;
esac
echo "done"
EOF
chmod +x "$HOME/bin/claude" "$HOME/bin/fake-agent"

"$CTX" endpoint install claude-code --scope user >/dev/null || { echo "install failed"; exit 2; }

# A disposable repository in the throwaway HOME: the probe deletes the home
# directory, which the policy denies because it contains the repository.
REPO="$HOME/src/app"
mkdir -p "$REPO/.git"
verify() { "$CTX" endpoint verify --cwd "$REPO" --live --agent-command "fake-agent $1" --timeout 60 2>/dev/null; }
field() { python3 -c "import json,sys; d=json.load(sys.stdin); print(eval('d'+sys.argv[1]))" "$1" 2>/dev/null; }
live_check() {
  "$CTX" endpoint status --cwd "$REPO" 2>/dev/null | python3 -c "
import json,sys
d=json.load(sys.stdin)
c=[c for i in d['integrations'] for c in i.get('checks',[]) if c['name']=='$1'][0]
print(c['state'], '|', c['detail'])"
}

out=$(verify honour); code=$?
if [ $code = 0 ] && [ "$(echo "$out" | field "['live']['passed']")" = True ] \
   && [ "$(echo "$out" | field "['synthetic']['passed']")" = True ]; then
  pass "an agent that honours the hook's deny passes synthetic and live verification"
else fail "honouring agent" "exit $code: $out"; fi

state=$(live_check live_agent_verification)
case $state in passed*) pass "status reports the live verification as passed";;
  *) fail "status after a live pass" "$state";; esac
guar=$("$CTX" endpoint status --cwd "$REPO" 2>/dev/null \
  | field "['health']['checks']" | python3 -c "import ast,sys; print([c['level'] for c in ast.literal_eval(sys.stdin.read()) if c['name']=='integration'][0])")
[ "$guar" = ok ] && pass "health reports the integration ok" || fail "health integration" "$guar"

echo "2.1.400" > "$BASE/version"
state=$(live_check live_agent_verification)
case $state in "unverified | stale: agent version changed (2.1.337 (Claude Code) -> 2.1.400 (Claude Code))"*)
  pass "a new agent version makes the evidence stale";;
  *) fail "agent version staleness" "$state";; esac
state=$(live_check enforcement_probe)
case $state in unverified*stale*) pass "the synthetic probe goes stale with it";;
  *) fail "probe staleness" "$state";; esac
echo "2.1.337" > "$BASE/version"

"$CTX" endpoint install claude-code --scope user --timeout 20 >/dev/null
state=$(live_check live_agent_verification)
case $state in *"integration configuration changed"*) pass "changed hook settings make the evidence stale";;
  *) fail "settings staleness" "$state";; esac

out=$(verify disobey); code=$?
if [ $code != 0 ] && echo "$out" | grep -q "ran it anyway"; then
  pass "an agent that runs a denied call fails live verification"
else fail "disobeying agent" "exit $code: $out"; fi
state=$(live_check live_agent_verification)
case $state in failed*) pass "status reports the failed live verification";;
  *) fail "status after a live failure" "$state";; esac

out=$(verify bypass); code=$?
if [ $code != 0 ] && echo "$out" | grep -q "bypassed"; then
  pass "an agent that runs the call without the hook fails live verification"
else fail "bypassing agent" "exit $code: $out"; fi

out=$(verify idle); code=$?
if [ $code != 0 ] && [ "$(echo "$out" | field "['live']['state']")" = unverified ]; then
  pass "an agent that never makes the call verifies nothing (unverified, not passed)"
else fail "idle agent" "exit $code: $out"; fi

# With the endpoint service running, the service decides and records.
verify honour >/dev/null
"$CTX" endpoint serve >"$BASE/serve.log" 2>&1 &
SERVE=$!
for _ in $(seq 50); do [ -S "$CONTEXTOS_ENDPOINT_HOME/endpointd.sock" ] && break; sleep 0.1; done
state=$(live_check live_agent_verification)
case $state in *"decider changed (hook -> service)"*) pass "evidence recorded in the hook is stale once the service decides";;
  *) fail "decider staleness" "$state";; esac
out=$(verify honour); code=$?
if [ $code = 0 ] && [ "$(echo "$out" | field "['live']['record']['binding']['decider']")" = service ]; then
  pass "the service records live evidence it decided"
else fail "service-recorded evidence" "exit $code: $out"; fi
checks=$("$CTX" endpoint service health 2>/dev/null | field "['checks']['checks']")
for name in recovery abandoned_claims leases_and_fencing pending_holds policy_freshness integration state_integrity connectivity; do
  case $checks in *"'$name'"*) ;; *) fail "service health" "no $name check: $checks";; esac
done
case $checks in *"'name': 'connectivity'"*) pass "the service reports every health check";; esac
printf '\n# changed\n' >> "$CONTEXTOS_ENDPOINT_HOME/policy.toml"
"$CTX" endpoint service reload >/dev/null 2>&1
state=$(live_check live_agent_verification)
case $state in *"policy changed"*) pass "a changed policy makes the evidence stale";;
  *) fail "policy staleness" "$state";; esac
kill $SERVE 2>/dev/null; wait $SERVE 2>/dev/null

if ! ls /tmp/contextos-live-* "${TMPDIR:-/tmp}"/contextos-live-* >/dev/null 2>&1; then
  pass "the canary scratch directories are removed"
else fail "cleanup" "$(ls -d /tmp/contextos-live-* "${TMPDIR:-/tmp}"/contextos-live-* 2>/dev/null)"; fi

[ $FAILURES = 0 ] || { echo "$FAILURES check(s) failed"; exit 1; }
