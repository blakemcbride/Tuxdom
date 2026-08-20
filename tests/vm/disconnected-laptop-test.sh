#!/usr/bin/env bash
#
# A laptop goes home.  The permissions go with it.
#
# The requirement this suite exists for, stated as the person who asked for it
# stated it:
#
#     "If a laptop is a member of this system and disconnects, all of the
#      permissions should remain cached until a re-connect.  I do not want the
#      user to be able to bypass login or other permissions by disconnecting."
#
# There are two halves to that and they fail in opposite directions, so both
# are checked here:
#
#   - what was ALLOWED must keep working, or the product punishes people for
#     leaving the building;
#   - what was DENIED must keep being denied, or disconnecting is a privilege
#     escalation and every central permission is advisory.
#
# The second half is the one that has to be tested by attempting the operation
# rather than by reading configuration back.  A denial that exists in a policy
# file and not in PAM's answer is worth nothing.
#
# The last section covers going backwards.  A signed policy proves the server
# wrote it, not that it wrote it recently, so a copy kept from a time when
# somebody had an entitlement is a valid document that grants it again.  That
# is the one way "disconnect and bypass" genuinely worked, and the machine
# refusing to move backwards is what closes it.
#
# Usage:  tests/vm/disconnected-laptop-test.sh [server-ip] [laptop-ip]
#
set -uo pipefail

SERVER="${1:-192.168.122.70}"
LAPTOP="${2:-192.168.122.71}"
KEY="${TUX_DEMO_KEY:-/tmp/sd-phase7/demo_key}"
BASE="https://$SERVER:8443"

ADMIN="${TUX_ADMIN:-admin}"
ADMIN_PW="${TUX_ADMIN_PASSWORD:-sd-test-admin-pw-1}"
USER_NAME="${TUX_USER:-mary}"
USER_PW="${TUX_PASSWORD:-mary-demo-password-1}"
LOCAL_USER="${TUX_LOCAL_USER:-opsadmin}"
LOCAL_PW="${TUX_LOCAL_PASSWORD:-recovery-pw-1}"

POLICY=/var/lib/tuxdom/policy.json
SEEN=/var/lib/tuxdom/policy.seen
SAVED=/root/policy.json.kept
SAVED_CACHE=/root/cache.db.kept
CACHE=/var/lib/tuxdom/cache.db

PASS=0; FAIL=0; SKIP=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
skip() { SKIP=$((SKIP+1)); echo "  SKIP  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }
note() { echo "        $1"; }

l_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$LAPTOP" "$@"; }

json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p"; }
jnum() { printf '%s' "$1" | sed -n "s/.*\"$2\":\\([0-9-]*\\).*/\\1/p"; }

UUID=""
rpc() {   # rpc <class> <method> <extra-json>
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"
}

login_works()  { l_ "python3 /root/login-probe.py $USER_NAME '$USER_PW' 2>&1" >/dev/null 2>&1; }
local_works()  { l_ "python3 /root/login-probe.py $LOCAL_USER '$LOCAL_PW' 2>&1" 2>&1 | grep -q "OK"; }

disconnect() { l_ "ip route replace blackhole $SERVER/32" >/dev/null 2>&1; sleep 2; }
reconnect()  { l_ "ip route del blackhole $SERVER/32" >/dev/null 2>&1; sleep 2; }

#  Every exit runs this, including the ones nobody planned.  A laptop left with
#  a blackhole route, or holding a policy this suite planted, becomes somebody
#  else's false failure a week from now -- and this project has already paid
#  for that lesson more than once.
#
#  Note bash does not stack EXIT traps: this is the only one in the file, and
#  adding a second anywhere below would silently replace it.
cleanup() {
    l_ "ip route del blackhole $SERVER/32" >/dev/null 2>&1
    l_ "rm -f $SAVED $SAVED_CACHE" >/dev/null 2>&1
    if [ -n "${USER_ID:-}" ]; then
        rpc services/Users setEnabled ",\"userId\":$USER_ID,\"enabled\":true" >/dev/null 2>&1
    fi
    if [ -n "${RULE_ID:-}" ]; then
        rpc services/Access delete ",\"accessRuleId\":$RULE_ID" >/dev/null 2>&1
    fi
    l_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
}
trap cleanup EXIT

echo "======================================================================"
echo "  A disconnected laptop  (server $SERVER, laptop $LAPTOP)"
echo "======================================================================"

# ------------------------------------------------------------------ set-up
sec "Before anything: the laptop is connected and working"

#  The console's own sign-in is not a service call like the others: no class,
#  and the token comes back as "uuid" rather than "_uuid".
R=$(rpc "" Login ",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"")
UUID=$(json "$R" uuid)
[ -n "$UUID" ] || { bad "cannot sign in to the console as $ADMIN; this suite needs it"; exit 1; }
ok "signed in to the console"

#  By id, found by exact name from the list -- never by a name match against
#  whatever the server happens to return.  An empty variable matching
#  everything is how this project once revoked a production machine.
USER_ID=$(rpc services/Users list "" \
    | tr '{' '\n' | grep "\"username\":\"$USER_NAME\"" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p' | head -1)
[ -n "$USER_ID" ] || { bad "cannot find $USER_NAME on the server"; exit 1; }

reconnect
l_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 8

l_ "getent passwd $USER_NAME" >/dev/null 2>&1 \
    && ok "$USER_NAME resolves on the laptop" \
    || { bad "$USER_NAME does not resolve; this suite needs a joined laptop"; exit 1; }

login_works && ok "$USER_NAME can log in while connected" \
            || { bad "$USER_NAME cannot log in to begin with; nothing below would mean anything"; exit 1; }

local_works && ok "the local recovery account works" \
            || bad "the local recovery account is already broken"

#  Kept NOW, while $USER_NAME still has the entitlement.  This is the copy the
#  rollback section puts back, and taking it at this moment is the whole point:
#  a policy saved after the entitlement was removed would deny $USER_NAME on
#  its own, so restoring it would "pass" the test whether the agent refused it
#  or accepted it.  That is a test that cannot fail, which is worse than no
#  test -- it reports the protection working on a machine that has none.
#  The credential cache is kept alongside the policy, because a rollback that
#  restores only the policy is not the interesting case.  Disabling somebody
#  while the laptop is connected purges their cached credential, so an old
#  policy on its own leaves them with no password to present -- which is a
#  second, independent protection and a good one.  Anyone actually rolling a
#  machine back takes both files, and a restore from a disk image brings both
#  back without anybody intending it.  Testing the easy version would report a
#  protection this product would not really have.
l_ "cp -p $POLICY $SAVED && cp -p $CACHE $SAVED_CACHE" >/dev/null 2>&1 \
    && ok "kept today's policy AND credential cache, while $USER_NAME is still allowed" \
    || bad "could not copy the policy and cache files"
ALLOW_VER=$(l_ "cat $SEEN 2>/dev/null" | tr -d '[:space:]')

BEFORE_VER=$(l_ "cat $SEEN 2>/dev/null" | tr -d '[:space:]')
if [ -n "$BEFORE_VER" ]; then
    ok "the laptop records the policy version it has applied ($BEFORE_VER)"
else
    bad "no policy version mark on the laptop" "expected $SEEN to exist after a check-in"
fi

# ================================================== half one: allowed stays allowed
sec "The laptop goes home"

disconnect
l_ "curl -sk --max-time 4 -o /dev/null $BASE/ 2>/dev/null" >/dev/null 2>&1 \
    && { bad "the laptop can still reach the server; nothing below would prove anything"; exit 1; } \
    || ok "the laptop cannot reach the server"

#  Restarted deliberately.  Anything still in memory would pass this section
#  without the cache being involved at all, which is the difference between
#  testing the product and testing the fact that a process is running.
l_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 6

l_ "getent passwd $USER_NAME" >/dev/null 2>&1 \
    && ok "identity still resolves, from cached policy, after a restart with no server" \
    || bad "the laptop forgot who $USER_NAME is once it was off the network"

l_ "id -nG $USER_NAME" >/dev/null 2>&1 \
    && ok "group membership still resolves offline" \
    || bad "groups are lost offline"

login_works && ok "$USER_NAME still logs in, from the offline cache" \
            || bad "OFFLINE LOCKOUT: leaving the building stopped $USER_NAME logging in"

local_works && ok "the local recovery account is unaffected" \
            || bad "LOCKOUT: nobody can get into this machine"

# ============================================ half two: denied stays denied
sec "A denial follows the laptop home"

#  The half that matters.  Everything above would also pass on a system where
#  offline meant "no policy, let the password decide" -- which is exactly the
#  bypass being tested for.  So: take the entitlement away while the laptop can
#  still hear it, then take the laptop away and attempt the operation.

RULE_ID=""
reconnect
sleep 2

#  Deny by disabling: one action, the leaver story the product is built around.
rpc services/Users setEnabled ",\"userId\":$USER_ID,\"enabled\":false" >/dev/null 2>&1
sleep 2
l_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 8

if login_works; then
    bad "the laptop still admits $USER_NAME while CONNECTED and disabled" \
        "the offline result below would mean nothing"
else
    ok "connected, the laptop refuses a disabled $USER_NAME"
fi

disconnect
l_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 6

#  The whole question, asked the only way that answers it.
if login_works; then
    bad "BYPASS: disconnecting let a disabled $USER_NAME log in again" \
        "the denial did not survive going offline"
else
    ok "disconnected, $USER_NAME is still refused -- the denial is cached too"
fi

LOG=$(l_ "journalctl -u tuxdom-agent -n 40 --no-pager" 2>/dev/null)
printf '%s' "$LOG" | grep -qi "cannot reach\|unreachable" \
    && ok "the agent says it cannot reach the server, rather than failing silently" \
    || note "the agent logged nothing about being unreachable (not fatal)"

local_works && ok "the local recovery account still works with everything denied" \
            || bad "LOCKOUT: denying a central user took the machine down with them"

# =============================================== going backwards on purpose
sec "Putting yesterday's permissions back"

#  $USER_NAME is still disabled at this point, deliberately.  The copy taken at
#  the top of this suite is from before that, when she could log in -- so if
#  the agent accepts it, she logs in again, and the check below fails loudly
#  instead of passing for the wrong reason.

#  The attack the version mark exists for, performed exactly as somebody would
#  perform it: keep the file while you have the entitlement, lose it, go
#  offline, put the file back.  It needs root on the laptop -- see the note at
#  the end of this suite about what that does and does not bound.

reconnect
l_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 8
NOW_VER=$(l_ "cat $SEEN 2>/dev/null" | tr -d '[:space:]')
if [ -n "$NOW_VER" ] && [ -n "$ALLOW_VER" ] && [ "$NOW_VER" -gt "$ALLOW_VER" ] 2>/dev/null; then
    ok "the laptop has moved forward since the copy was taken ($ALLOW_VER -> $NOW_VER)"
else
    skip "the policy version did not advance ($ALLOW_VER -> $NOW_VER)" \
         "without a forward step there is nothing to roll back from"
fi

disconnect
l_ "cp -p $SAVED $POLICY && cp -p $SAVED_CACHE $CACHE && systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 6

LOG=$(l_ "journalctl -u tuxdom-agent -n 40 --no-pager" 2>/dev/null)

if printf '%s' "$LOG" | grep -qi "older copy\|already applied"; then
    ok "the agent detects the policy has gone backwards and says so"
else
    bad "the agent accepted an older policy without comment" \
        "$(printf '%s' "$LOG" | tail -4)"
fi

#  Naming both versions is the difference between a message somebody can act on
#  and one they file a ticket about.  This project's own history is full of
#  failures whose message named something other than the cause.
printf '%s' "$LOG" | grep -qE "version [0-9]+" \
    && ok "the message names the versions involved" \
    || bad "the message does not say which versions" "$(printf '%s' "$LOG" | tail -2)"

#  The check this whole section exists for.  $USER_NAME is disabled centrally;
#  the file now on disk is a validly signed policy from when she was not.
if login_works; then
    bad "ROLLBACK BYPASS: an old policy file gave a disabled $USER_NAME her access back" \
        "kept at version $ALLOW_VER, restored after being disabled at version $NOW_VER"
else
    ok "a disabled $USER_NAME stays disabled even holding the policy that allowed her"
fi

local_works && ok "refusing the rolled-back policy does not lock the machine" \
            || bad "LOCKOUT: rejecting a bad policy left nobody able to log in"

#  Negative control: show the refusal above came from the version mark and not
#  from something incidental.  Without this, a laptop that refused the login
#  for an unrelated reason -- a broken agent, a lost cache -- would report the
#  protection working when nothing was protecting anything.  So remove the
#  mark, leave everything else exactly as it is, and the same rolled-back
#  policy must now be accepted and must let a disabled person in.
l_ "rm -f $SEEN && cp -p $SAVED $POLICY && cp -p $SAVED_CACHE $CACHE && systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 6
if login_works; then
    ok "with the mark removed the same rollback DOES work -- the mark is what stopped it"
else
    bad "the rollback failed even with the mark gone" \
        "something other than the version check is refusing this login, so the check above proved nothing"
fi

sec "And it recovers by itself"

rpc services/Users setEnabled ",\"userId\":$USER_ID,\"enabled\":true" >/dev/null 2>&1
sleep 2

#  A security control that needs a support call to undo is one administrators
#  turn off.  Reconnecting has to be the whole remedy.
reconnect
l_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 10

login_works && ok "back on the network, the laptop fetches current policy and works again" \
            || bad "the laptop did not recover after reconnecting" \
                   "$(l_ "journalctl -u tuxdom-agent -n 6 --no-pager" 2>/dev/null | tail -3)"

MODE=$(l_ "stat -c %a $SEEN" 2>/dev/null)
[ "$MODE" = "600" ] && ok "the version mark is not readable by ordinary users (mode $MODE)" \
                    || bad "the version mark is mode ${MODE:-missing}, expected 600"

# ===================================================================== done
echo
echo "======================================================================"
printf "  %d passed, %d failed" "$PASS" "$FAIL"
[ "$SKIP" -gt 0 ] && printf ", %d skipped" "$SKIP"
echo
echo "======================================================================"
echo
echo "  What this suite does NOT prove, stated so nobody reads more into it:"
echo
echo "  The rollback above needs root on the laptop, and root on the laptop"
echo "  can defeat local enforcement by other means -- editing /etc/passwd,"
echo "  patching the agent, or booting single-user.  The version mark turns"
echo "  the easiest of those from a file copy into something that has to"
echo "  subvert the agent, and it catches an innocent restore from an old"
echo "  disk image, which is the case that happens without an attacker."
echo "  It is not a boundary against a determined local administrator."
echo
echo "  What does bound that person is the half the laptop cannot decide:"
echo "  Kerberos tickets and shared directories, which the KDC and the file"
echo "  server answer.  Offline, those simply do not work."
echo
[ "$FAIL" -eq 0 ]
