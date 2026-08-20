#!/usr/bin/env bash
#
# Destructive test: the database goes away underneath a running server.
#
# Product plan section 33 lists this among the destructive tests, and
# docs/failure-matrix.md makes four specific claims about it that were written
# down and never demonstrated:
#
#   - the agent API returns 503, not 500 -- "try again", not "your request was
#     wrong", because an agent should back off rather than treat its own
#     request as malformed;
#   - agents keep serving cached policy, so NSS still resolves;
#   - offline login still works for anyone who has signed in here before;
#   - the administrator is told what is wrong in words that name the cause.
#
# And one the matrix implies without stating: it all comes back when the
# database does, with nothing restarted by hand.
#
# Usage:  tests/vm/database-unavailable-test.sh [server-ip] [client-ip]
#
set -uo pipefail

SERVER="${1:-192.168.122.70}"
CLIENT="${2:-192.168.122.71}"
KEY="${TUX_DEMO_KEY:-/tmp/sd-phase7/demo_key}"
USER_NAME="${TUX_USER:-mary}"
USER_PW="${TUX_PASSWORD:-mary-demo-password-1}"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

s_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$SERVER" "$@"; }
c_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$CLIENT" "$@"; }

restore_db() {
    s_ 'systemctl start postgresql >/dev/null 2>&1' || true
}
trap restore_db EXIT

echo "======================================================================"
echo "  The database goes away  (server $SERVER, computer $CLIENT)"
echo "======================================================================"

# ---------------------------------------------------------------- baseline
sec "Before: everything works"

if c_ "getent passwd $USER_NAME" >/dev/null 2>&1; then
    ok "$USER_NAME resolves on the computer"
else
    bad "$USER_NAME does not resolve; the test needs a joined computer and a central user"
    echo; echo "PASS=$PASS FAIL=$FAIL"; exit 1
fi

# A login now, so there is something in the offline cache to test with later.
if c_ "python3 /root/login-probe.py $USER_NAME '$USER_PW'" >/dev/null 2>&1; then
    ok "$USER_NAME can log in, and is now in this computer's offline cache"
else
    bad "$USER_NAME cannot log in before the database is stopped"
    echo; echo "PASS=$PASS FAIL=$FAIL"; exit 1
fi

# ---------------------------------------------------------------- stop it
#  Captured while the database is still UP, so the offline comparison later has
#  something true to compare against rather than a hardcoded guess.
ONLINE_GROUPS=$(c_ "id -Gn $USER_NAME" 2>&1 | tr ' ' '\n' | sort | tr '\n' ' ')

sec "Stopping PostgreSQL"

s_ 'systemctl stop postgresql' >/dev/null 2>&1
sleep 3
if s_ 'systemctl is-active --quiet postgresql'; then
    bad "PostgreSQL is still running; the rest of this test would prove nothing"
    echo; echo "PASS=$PASS FAIL=$FAIL"; exit 1
fi
ok "PostgreSQL is stopped"

# ---------------------------------------------------------------- the API
sec "The agent API says 'try again', not 'you are wrong'"

# Probed through the agent's own check-in rather than by curl.
#
# Every unauthenticated shortcut is rejected before the database is touched, and
# rightly so: an empty body is a bad request whatever the database is doing, and
# enroll checks the TLS certificate binding first precisely so that a man in the
# middle learns nothing about whether a code was valid.  The agent is the only
# caller that gets far enough to ask the database a question, which makes it the
# only honest probe -- and it is the caller whose behaviour this is about.
c_ 'systemctl restart tuxdom-agent' >/dev/null 2>&1
sleep 8
LOG=$(c_ 'journalctl -u tuxdom-agent -n 20 --no-pager' 2>/dev/null)
if printf '%s' "$LOG" | grep -q "http 503"; then
    ok "the agent's check-in is answered 503 Service Unavailable"
elif printf '%s' "$LOG" | grep -q "http 500"; then
    bad "the agent's check-in is answered 500" \
        "500 tells an agent its request was wrong, so it has no reason to retry -- and docs/failure-matrix.md promises 503"
else
    bad "could not tell what the agent's check-in was answered" \
        "$(printf '%s' "$LOG" | grep -i 'check-in' | tail -1)"
fi

# The console is a database-backed application: it is expected to be down, and
# that is fine -- what matters is that it fails rather than serving stale or
# wrong answers.
CONSOLE=$(s_ "curl -sk -o /dev/null -w '%{http_code}' --max-time 10 -X POST https://127.0.0.1:8443/rest \
           -H 'Content-Type: application/json' -d '{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"x\"}'" 2>/dev/null)
[ -n "$CONSOLE" ] && ok "the console answers rather than hanging (HTTP $CONSOLE)" \
                  || bad "the console hung with the database down"

# ---------------------------------------------------------------- the client
sec "Managed computers keep working"

OUT=$(c_ "getent passwd $USER_NAME" 2>&1)
case "$OUT" in
    "$USER_NAME":*) ok "$USER_NAME still resolves -- NSS is answered from cached policy" ;;
    *)              bad "$USER_NAME stopped resolving when the database went down" "$OUT" ;;
esac

#  Group membership must survive the database going down -- which is what this
#  is checking, and it is deliberately NOT checking for one named group.
#
#  It used to assert that the user was in "tuxdom-sudo", and that failed
#  the day the seeded access rules stopped granting this particular user sudo on
#  this particular computer.  The product was right: nobody on an Accounting
#  machine had sudo, so the synthetic group was correctly empty.  The test was
#  asserting a fact about demo data it did not create, which is how a test comes
#  to report a defect that does not exist.
#
#  Comparing the group list against the one captured while the database was UP
#  tests the actual property and cannot rot: whatever groups this user has, they
#  must still be there offline.
OFFLINE_GROUPS=$(c_ "id -Gn $USER_NAME" 2>&1 | tr ' ' '\n' | sort | tr '\n' ' ')
if [ "$OFFLINE_GROUPS" = "$ONLINE_GROUPS" ]; then
    ok "group membership survives too (offline: ${OFFLINE_GROUPS:-none})"
else
    bad "group membership changed when the database went down" \
        "online: '$ONLINE_GROUPS'  offline: '$OFFLINE_GROUPS'"
fi

# The agent was restarted above, with the database already down.
if c_ "getent passwd $USER_NAME" >/dev/null 2>&1; then
    ok "the agent restarts and serves its cached policy with the server unreachable"
else
    bad "the agent could not serve cached policy after a restart"
fi

OUT=$(c_ "python3 /root/login-probe.py $USER_NAME '$USER_PW'" 2>&1)
[ $? -eq 0 ] && ok "offline login works -- $OUT" || bad "offline login failed" "$OUT"

OUT=$(c_ "python3 /root/login-probe.py $USER_NAME 'definitely-wrong'" 2>&1); RC=$?
[ $RC -ne 0 ] && ok "a wrong password is still refused offline" \
              || bad "offline login accepted a WRONG password" "$OUT"

# ---------------------------------------------------------------- diagnostics
sec "The administrator is told what is wrong"

OUT=$(s_ 'tuxdom-server status 2>&1' 2>&1)
printf '%s' "$OUT" | grep -q "UNREACHABLE" \
    && ok "status names the database as unreachable" \
    || bad "status does not report the database" "$(printf '%s' "$OUT" | head -3)"
printf '%s' "$OUT" | grep -qi "systemctl status postgresql" \
    && ok "and says what to do about it" \
    || bad "status does not suggest a next step"
printf '%s' "$OUT" | grep -qi "cached policy\|keep working" \
    && ok "and says managed computers keep working, which is the reassuring half" \
    || bad "status does not say that computers keep working"

# ---------------------------------------------------------------- recovery
sec "It recovers when the database does, with nothing restarted"

s_ 'systemctl start postgresql' >/dev/null 2>&1
sleep 8

for i in $(seq 1 20); do
    R=$(s_ "curl -sk -o /dev/null -w '%{http_code}' --max-time 5 -X POST https://127.0.0.1:8443/rest -d '{}'" 2>/dev/null)
    [ "$R" = "200" ] && break
    sleep 3
done
[ "${R:-}" = "200" ] && ok "the console answers again without the server being restarted" \
                     || bad "the console did not recover (HTTP ${R:-none})"

OUT=$(s_ 'tuxdom-server status 2>&1' 2>&1)
printf '%s' "$OUT" | grep -q "^Database:.*OK" \
    && ok "status reports the database healthy again" \
    || bad "status still reports a problem" "$(printf '%s' "$OUT" | head -3)"

c_ 'systemctl restart tuxdom-agent' >/dev/null 2>&1
sleep 8
OUT=$(c_ "python3 /root/login-probe.py $USER_NAME '$USER_PW'" 2>&1)
[ $? -eq 0 ] && ok "the computer authenticates against the server again" \
             || bad "the computer did not recover" "$OUT"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
