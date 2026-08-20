#!/usr/bin/env bash
#
# join is interrupted, and must leave nothing behind.
#
# The last row of docs/failure-matrix.md that was reasoned about rather than
# driven.  The claim is specific: any failure after the first file is written
# undoes everything -- authselect reverted, and the config, machine key,
# server certificate, policy and cache all removed -- because a machine left
# half-joined is worse than one that never joined.  It is worse because the
# console shows it as a computer, while the computer itself cannot authenticate
# anyone, and the person holding the keyboard has no reason to suspect the join.
#
# WHERE THE FAILURE IS INJECTED
#
# At the PAM wiring step, which the client's own comment calls "the last and
# riskiest step".  That is the honest place: it is the last thing join does
# before the agent starts, so every file the command writes already exists when
# it fails, which is exactly the state the rollback has to clean up.  Injecting
# earlier would test less.
#
# The tool is replaced with one that exits non-zero rather than killing the
# process at a guessed moment, so the same state is reached every run.
#
# Usage:  tests/vm/join-rollback-test.sh [client-ip] [server-url]
#
set -uo pipefail

CLIENT="${1:-192.168.122.72}"
SERVER_URL="${2:-https://192.168.122.70:8443}"
SERVER_IP="${TUX_SERVER_IP:-192.168.122.70}"
KEY="${TUX_DEMO_KEY:-/tmp/sd-phase7/demo_key}"
#  A console administrator is needed to mint enrollment codes.  The environment
#  wins, and first-admin-password.txt is the fallback -- note that the file is a
#  note to a person ("Username: ... / Password: ... / delete this file"), not a
#  bare secret, so it has to be parsed rather than read whole.  It also stops
#  matching the moment anyone changes the password, which is why it is only the
#  fallback: a test that fails on a stale file fails for a reason that has
#  nothing to do with what it is testing.
ADMIN_USER="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"
LOCAL_USER="${TUX_LOCAL_USER:-opsadmin}"
LOCAL_PW="${TUX_LOCAL_PASSWORD:-recovery-pw-1}"

WIRE=/usr/libexec/tuxdom/tuxdom-pam-wire

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

c_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$CLIENT" "$@"; }
s_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$SERVER_IP" "$@"; }

#  However this ends, the machine must not be left with a sabotaged wiring tool.
restore_tool() {
    c_ "test -f ${WIRE}.sdbak && mv -f ${WIRE}.sdbak $WIRE && chmod 755 $WIRE" >/dev/null 2>&1
}
trap restore_tool EXIT

new_code() {
    local pw uuid
    pw="$ADMIN_PW"
    [ -n "$pw" ] || pw=$(s_ "sed -n 's/^ *Password: *//p' /var/lib/tuxdom-server/first-admin-password.txt 2>/dev/null | head -1 | tr -d ' \r'")
    uuid=$(s_ "curl -sk --max-time 20 -X POST https://127.0.0.1:8443/rest -H 'Content-Type: application/json' \
        -d '{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"$ADMIN_USER\",\"password\":\"$pw\"}'" 2>/dev/null \
        | sed -n 's/.*\"uuid\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p')
    [ -n "$uuid" ] || return 1
    s_ "curl -sk --max-time 20 -X POST https://127.0.0.1:8443/rest -H 'Content-Type: application/json' \
        -d '{\"_uuid\":\"$uuid\",\"_class\":\"services/Computers\",\"_method\":\"createEnrollmentCode\"}'" 2>/dev/null \
        | sed -n 's/.*\"code\"[[:space:]]*:[[:space:]]*\"\([^\"]*\)\".*/\1/p'
}

# Everything join is supposed to remove.
STATE_FILES="/etc/tuxdom/agent.conf /etc/tuxdom/machine.key \
/etc/tuxdom/server.crt /var/lib/tuxdom/policy.json /var/lib/tuxdom/cache.db"

leftovers() { c_ "ls $STATE_FILES 2>/dev/null" 2>/dev/null; }

echo "======================================================================"
echo "  join is interrupted  (client $CLIENT)"
echo "======================================================================"

# ---------------------------------------------------------------- preconditions
sec "Preconditions"

c_ "test -x $WIRE" && ok "the client package is installed" \
                   || { bad "no client package on $CLIENT"; exit 1; }

c_ "tuxdom leave >/dev/null 2>&1"; sleep 2
if [ -z "$(leftovers)" ]; then
    ok "the computer starts unjoined, with no leftover state"
else
    bad "state remains before the test even begins" "$(leftovers)"
fi

c_ "runuser -u nobody -- su - $LOCAL_USER -c 'echo BASE_OK' 2>&1 | grep -q BASE_OK" \
    && echo "        (local login checked below by password, not by this)" || true

# ---------------------------------------------------------------- the failure
sec "join fails at the PAM wiring step"

CODE=$(new_code)
[ -n "$CODE" ] && ok "got an enrollment code from the server" \
               || { bad "could not create an enrollment code"; exit 1; }

#  Fail only on "enable".  "disable" must still work, or the rollback itself
#  would be the thing that breaks, and the test would pass for the wrong reason.
c_ "cp -p $WIRE ${WIRE}.sdbak && cat > $WIRE <<'EOF'
#!/bin/sh
if [ \"\$1\" = enable ]; then
    echo 'tuxdom-pam-wire: injected failure' >&2
    exit 1
fi
exec ${WIRE}.sdbak \"\$@\"
EOF
chmod 755 $WIRE" >/dev/null 2>&1
c_ "$WIRE enable >/dev/null 2>&1" && bad "the injected failure does not fail" \
                                  || ok "the wiring step is rigged to fail"

#  join takes the server on the command line and prompts for the code, so the
#  code goes in on stdin.  Passing it as a flag silently left join sitting at
#  its prompt, where it failed for want of input -- and every rollback check
#  below then passed against a join that had never written anything.
OUT=$(c_ "printf '%s\n' '$CODE' | tuxdom join $SERVER_URL 2>&1" 2>&1)
RC=$?
[ "$RC" -ne 0 ] && ok "join returned non-zero" \
                || bad "join reported success despite the wiring failure"

#  Prove the run actually reached the step under test.  Without this the
#  rollback checks below pass for a join that never started.
printf '%s' "$OUT" | grep -qi "enrolled\|Could not configure this computer" \
    && ok "the join got as far as the wiring step before failing" \
    || bad "join failed before it reached the step under test" "$(printf '%s' "$OUT" | tail -3)"

printf '%s' "$OUT" | grep -qi "has been undone\|local logins are unaffected" \
    && ok "and says so in words: everything it changed has been undone" \
    || bad "join did not tell the administrator it rolled back" "$(printf '%s' "$OUT" | tail -3)"

# ---------------------------------------------------------------- nothing left
sec "Nothing is left behind"

LEFT=$(leftovers)
[ -z "$LEFT" ] && ok "config, machine key, certificate, policy and cache are all gone" \
               || bad "state survived the rollback" "$LEFT"

c_ "systemctl is-enabled tuxdom-agent 2>/dev/null | grep -q enabled" \
    && bad "the agent was left enabled" \
    || ok "the agent is not left enabled"

#  The point of the row: a half-joined machine still logs its own people in.
c_ "runuser -u nobody -- su - $LOCAL_USER -c 'echo LOCAL_OK' 2>&1 | grep -q LOCAL_OK" >/dev/null 2>&1
OUTL=$(c_ "python3 /root/login-probe.py $LOCAL_USER '$LOCAL_PW' 2>&1" 2>&1)
printf '%s' "$OUTL" | grep -q "OK" \
    && ok "the local administrator can still log in" \
    || bad "LOCKOUT: local login broken by a failed join" "$OUTL"

c_ "grep -q tuxdom /etc/nsswitch.conf" \
    && bad "nsswitch.conf still references this software" \
    || ok "nsswitch.conf carries no trace of the failed join"

# ---------------------------------------------------------------- recovery
sec "It joins normally once the fault is removed"

restore_tool
trap - EXIT
c_ "$WIRE enable >/dev/null 2>&1; $WIRE disable >/dev/null 2>&1"; sleep 1

CODE2=$(new_code)
[ -n "$CODE2" ] && ok "got a second enrollment code" || bad "could not create a second code"

OUT2=$(c_ "printf '%s\n' '$CODE2' | tuxdom join $SERVER_URL 2>&1" 2>&1)
if [ $? -eq 0 ]; then
    ok "join succeeds on the retry -- the failure left nothing in the way"
else
    bad "the retry failed" "$(printf '%s' "$OUT2" | tail -3)"
fi
sleep 6
c_ "tuxdom status 2>&1 | grep -q 'Agent: *running'" \
    && ok "the agent is running" || bad "the agent is not running after the retry"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
