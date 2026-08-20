#!/usr/bin/env bash
#
# Phase 3 exit criterion, from IMPLEMENTATION-PLAN.md section 16:
#
#   The administrator can allow Accounting users onto Accounting computers while
#   preventing them from logging into Developer computers.
#
# Two real machines, because the whole point is that the same person gets a
# different answer on different computers.  Authorization is checked through the
# actual PAM account stack on each machine, not by reading the policy document
# -- a policy that says the right thing and a login that behaves differently is
# precisely the bug this test exists to catch.
#
# --uts=private gives each container its own hostname while --network=host keeps
# the server reachable; without it both machines would report the host's name
# and be indistinguishable in the console.
#
# Usage:  tests/integration/phase3-test.sh [server-url]
#
set -u

SERVER="${1:-http://localhost:8001}"
IMAGE="localhost/sd-fedora-systemd:44"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
RPM_DIR="$REPO/packaging/client-rpm/out"

ACC_CTR="sd-p3-acct-$$"
DEV_CTR="sd-p3-dev-$$"

PASS=0
FAIL=0
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL+1)); }
sec() { echo; echo "== $1"; }

cleanup() {
    sudo -n podman rm -f "$ACC_CTR" "$DEV_CTR" >/dev/null 2>&1 || true
    # Put the starting rule back so other suites keep working against this database.
    if [ -n "${UUID:-}" ]; then
        rpc services/Access create ',"permission":"LOGIN","subjects":[{"type":"ALL_USERS"}],"targets":[{"type":"ALL_COMPUTERS"}],"description":"restored by phase3-test cleanup"' >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

acc() { sudo -n podman exec "$ACC_CTR" "$@"; }
dev() { sudo -n podman exec "$DEV_CTR" "$@"; }

# ---------------------------------------------------------------------------
sec "Two machines"

RPM_FILE=$(ls -1 "$RPM_DIR"/tuxdom-client-*.rpm 2>/dev/null | head -1)
[ -n "$RPM_FILE" ] || { echo "No RPM. Run packaging/client-rpm/build-client-rpm.sh first."; exit 1; }

UPSTREAM_DNS=$(resolvectl status 2>/dev/null | sed -n 's/.*Current DNS Server: *//p' | head -1)
[ -z "$UPSTREAM_DNS" ] && UPSTREAM_DNS=$(grep -m1 '^nameserver' /etc/resolv.conf | awk '{print $2}')

start_machine() {   # start_machine <container> <hostname>
    sudo -n podman run -d --name "$1" --network=host --uts=private --hostname "$2" \
         --privileged --systemd=always "$IMAGE" >/dev/null 2>&1 || return 1
    for i in $(seq 1 30); do
        sudo -n podman exec "$1" systemctl is-system-running >/dev/null 2>&1 && break
        sleep 1
    done
    sudo -n podman exec "$1" bash -c "printf 'nameserver %s\n' '$UPSTREAM_DNS' > /etc/resolv.conf"
    sudo -n podman cp "$RPM_FILE" "$1:/tmp/client.rpm"
    sudo -n podman exec "$1" dnf -y install /tmp/client.rpm pamtester >/dev/null 2>&1
    sudo -n podman exec "$1" useradd -m -G wheel localadmin >/dev/null 2>&1
    sudo -n podman exec "$1" bash -c 'echo "localadmin:local-admin-pw-1" | chpasswd' >/dev/null 2>&1
    sudo -n podman exec "$1" rpm -q tuxdom-client >/dev/null 2>&1
}

start_machine "$ACC_CTR" accounting-pc && ok "accounting-pc is up with the client installed" \
    || { bad "could not prepare accounting-pc"; exit 1; }
start_machine "$DEV_CTR" developer-pc && ok "developer-pc is up with the client installed" \
    || { bad "could not prepare developer-pc"; exit 1; }

# ---------------------------------------------------------------------------
sec "People and groups"

ADMIN_PW="$(sed -n 's/^Password: //p' "$REPO/admin/src/main/backend/first-admin-password.txt" 2>/dev/null)"
UUID=$(curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
       -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" \
       | sed -n 's/.*"uuid":"\([^"]*\)".*/\1/p')
[ -n "$UUID" ] || { bad "could not sign in to the console"; exit 1; }

rpc() { curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"; }
jnum() { printf '%s' "$1" | sed -n "s/.*\"$2\":\\([0-9-]*\\).*/\\1/p"; }

S=$$
MARY="p3mary$S"; BOB="p3bob$S"
ACCT_G="p3accounting$S"; DEV_G="p3developers$S"
PW="phase3-password-1"

MARY_ID=$(jnum "$(rpc services/Users create ",\"username\":\"$MARY\",\"displayName\":\"Mary\",\"password\":\"$PW\"")" userId)
BOB_ID=$(jnum  "$(rpc services/Users create ",\"username\":\"$BOB\",\"displayName\":\"Bob\",\"password\":\"$PW\"")" userId)
[ -n "$MARY_ID" ] && [ -n "$BOB_ID" ] && ok "created two people" || bad "could not create people"

ACCT_GID=$(jnum "$(rpc services/Groups create ",\"name\":\"$ACCT_G\",\"description\":\"Accounting\"")" groupId)
DEV_GID=$(jnum  "$(rpc services/Groups create ",\"name\":\"$DEV_G\",\"description\":\"Developers\"")" groupId)
[ -n "$ACCT_GID" ] && [ -n "$DEV_GID" ] && ok "created Accounting and Developers" || bad "could not create groups"

rpc services/Groups setMembership ",\"userId\":$MARY_ID,\"groupId\":$ACCT_GID,\"member\":true" >/dev/null
rpc services/Groups setMembership ",\"userId\":$BOB_ID,\"groupId\":$DEV_GID,\"member\":true" >/dev/null
ok "Mary is in Accounting, Bob is in Developers"

# ---------------------------------------------------------------------------
sec "Both computers join"

join_machine() {   # join_machine <exec-fn> <name>
    local code
    code=$(rpc services/Computers createEnrollmentCode ",\"note\":\"phase3-$2\"" \
           | sed -n 's/.*"code":"\([^"]*\)".*/\1/p')
    [ -n "$code" ] || return 1
    sudo -n podman exec "$1" bash -c "echo $code | tuxdom join $SERVER" >/dev/null 2>&1
    sudo -n podman exec "$1" sed -n 's/^MachineId = //p' /etc/tuxdom/agent.conf | tr -d '\r\n'
}

ACC_MID=$(join_machine "$ACC_CTR" accounting)
DEV_MID=$(join_machine "$DEV_CTR" developer)
[ -n "$ACC_MID" ] && [ -n "$DEV_MID" ] && ok "both computers joined" || bad "a computer failed to join"

CLIST=$(rpc services/Computers list "")
ACC_CID=$(printf '%s' "$CLIST" | tr '{' '\n' | grep -F "\"machineId\":\"$ACC_MID\"" | sed -n 's/.*"computerId":\([0-9]*\).*/\1/p')
DEV_CID=$(printf '%s' "$CLIST" | tr '{' '\n' | grep -F "\"machineId\":\"$DEV_MID\"" | sed -n 's/.*"computerId":\([0-9]*\).*/\1/p')
[ -n "$ACC_CID" ] && [ -n "$DEV_CID" ] && ok "both appear in the console (ids $ACC_CID, $DEV_CID)" \
    || { bad "computers not found in the console"; exit 1; }

# ---------------------------------------------------------------------------
sec "Computer groups"

ACC_CGID=$(jnum "$(rpc services/ComputerGroups create ",\"name\":\"Accounting Computers $S\"")" computerGroupId)
DEV_CGID=$(jnum "$(rpc services/ComputerGroups create ",\"name\":\"Developer Computers $S\"")" computerGroupId)
[ -n "$ACC_CGID" ] && [ -n "$DEV_CGID" ] && ok "created two computer groups" || bad "could not create computer groups"

rpc services/ComputerGroups setMembership ",\"computerGroupId\":$ACC_CGID,\"computerId\":$ACC_CID,\"member\":true" >/dev/null
rpc services/ComputerGroups setMembership ",\"computerGroupId\":$DEV_CGID,\"computerId\":$DEV_CID,\"member\":true" >/dev/null
ok "each computer is in its own group"

# ---------------------------------------------------------------------------
sec "Rules replace the blanket grant"

# Remove every existing rule, including the starting "everyone, everywhere" one.
# Until this happens the new rules cannot be observed to do anything.
RULES=$(rpc services/Access list "")
for RID in $(printf '%s' "$RULES" | tr '{' '\n' | sed -n 's/.*"ruleId":\([0-9]*\).*/\1/p'); do
    rpc services/Access delete ",\"ruleId\":$RID" >/dev/null
done
R=$(rpc services/Access list "")
case "$R" in
    *'"ruleId"'*) bad "rules remain after clearing" ;;
    *) ok "all rules cleared -- the system is now default-deny" ;;
esac

R=$(rpc services/Access create ",\"permission\":\"LOGIN\",\"subjects\":[{\"type\":\"GROUP\",\"id\":$ACCT_GID}],\"targets\":[{\"type\":\"COMPUTER_GROUP\",\"id\":$ACC_CGID}]")
case "$R" in
    *"may log in to"*) ok "rule reads back as a sentence: $(printf '%s' "$R" | sed -n 's/.*"sentence":"\([^"]*\)".*/\1/p')" ;;
    *) bad "rule creation" "$R" ;;
esac
rpc services/Access create ",\"permission\":\"LOGIN\",\"subjects\":[{\"type\":\"GROUP\",\"id\":$DEV_GID}],\"targets\":[{\"type\":\"COMPUTER_GROUP\",\"id\":$DEV_CGID}]" >/dev/null
ok "Developers may sign in to Developer Computers"

# ---------------------------------------------------------------------------
sec "The server's own answer"

R=$(rpc services/Access explain ",\"userId\":$MARY_ID,\"computerId\":$ACC_CID")
case "$R" in
    *"is allowed by a rule"*) ok "explain: Mary is allowed on accounting-pc" ;;
    *) bad "explain (mary/accounting)" "$R" ;;
esac
R=$(rpc services/Access explain ",\"userId\":$MARY_ID,\"computerId\":$DEV_CID")
case "$R" in
    *"no rule granting access"*) ok "explain: Mary has no rule for developer-pc" ;;
    *) bad "explain (mary/developer)" "$R" ;;
esac

R=$(rpc services/Access forComputer ",\"computerId\":$ACC_CID")
case "$R" in *"$MARY"*) ok "accounting-pc lists Mary among its users" ;; *) bad "forComputer" "$R" ;; esac
case "$R" in *"$BOB"*) bad "accounting-pc wrongly lists Bob" ;; *) ok "accounting-pc does not list Bob" ;; esac

# ---------------------------------------------------------------------------
sec "What the machines actually do"

# Force both agents to refetch policy rather than waiting out the check-in
# interval.  Restarting the unit is what a real machine does on reboot, and it
# keeps the test to seconds instead of the five minutes a scheduled check-in
# would take.
#
# Note what this does NOT paper over: the PAM checks below go to the server on
# every login, so they would pass even with a stale cached policy.  Only the
# getent checks depend on the snapshot, because NSS is answered from cache by
# design so lookups never touch the network.
acc systemctl restart tuxdom-agent >/dev/null 2>&1
dev systemctl restart tuxdom-agent >/dev/null 2>&1
for i in $(seq 1 30); do
    acc getent passwd "$MARY" >/dev/null 2>&1 && dev getent passwd "$BOB" >/dev/null 2>&1 && break
    sleep 1
done

[ -n "$(acc getent passwd "$MARY" 2>/dev/null)" ] \
    && ok "Mary resolves on accounting-pc" || bad "Mary does not resolve on accounting-pc"
[ -z "$(acc getent passwd "$BOB" 2>/dev/null)" ] \
    && ok "Bob does not resolve on accounting-pc" || bad "Bob resolves on accounting-pc"
[ -n "$(dev getent passwd "$BOB" 2>/dev/null)" ] \
    && ok "Bob resolves on developer-pc" || bad "Bob does not resolve on developer-pc"
[ -z "$(dev getent passwd "$MARY" 2>/dev/null)" ] \
    && ok "Mary does not resolve on developer-pc" || bad "Mary resolves on developer-pc"

# THE exit criterion, through the real PAM stack.
OUT=$(acc bash -c "echo '$PW' | pamtester system-auth $MARY authenticate 2>&1")
case "$OUT" in
    *authenticated*) ok "Mary can sign in to accounting-pc" ;;
    *) bad "Mary cannot sign in to her own computer" "$OUT" ;;
esac

OUT=$(dev bash -c "echo '$PW' | pamtester system-auth $MARY authenticate 2>&1" || true)
case "$OUT" in
    *authenticated*) bad "Mary signed in to developer-pc, which she must not" "$OUT" ;;
    *) ok "Mary is refused on developer-pc" ;;
esac

OUT=$(dev bash -c "echo '$PW' | pamtester system-auth $BOB authenticate 2>&1")
case "$OUT" in
    *authenticated*) ok "Bob can sign in to developer-pc" ;;
    *) bad "Bob cannot sign in to his own computer" "$OUT" ;;
esac

OUT=$(acc bash -c "echo '$PW' | pamtester system-auth $BOB authenticate 2>&1" || true)
case "$OUT" in
    *authenticated*) bad "Bob signed in to accounting-pc, which he must not" "$OUT" ;;
    *) ok "Bob is refused on accounting-pc" ;;
esac

# ---------------------------------------------------------------------------
sec "DENY beats a grant"

# Broad grant, then carve Mary out of it.  If a grant could override a denial,
# this exception could not be expressed at all.
rpc services/Access create ",\"permission\":\"LOGIN\",\"subjects\":[{\"type\":\"ALL_USERS\"}],\"targets\":[{\"type\":\"COMPUTER\",\"id\":$DEV_CID}]" >/dev/null
rpc services/Access create ",\"permission\":\"DENY\",\"subjects\":[{\"type\":\"USER\",\"id\":$MARY_ID}],\"targets\":[{\"type\":\"COMPUTER\",\"id\":$DEV_CID}]" >/dev/null

R=$(rpc services/Access explain ",\"userId\":$MARY_ID,\"computerId\":$DEV_CID")
case "$R" in
    *"blocked by a rule"*) ok "explain names the DENY rule as the reason" ;;
    *) bad "DENY not reported as the reason" "$R" ;;
esac

dev systemctl restart tuxdom-agent >/dev/null 2>&1
for i in $(seq 1 30); do
    dev getent passwd "$BOB" >/dev/null 2>&1 && break
    sleep 1
done

OUT=$(dev bash -c "echo '$PW' | pamtester system-auth $MARY authenticate 2>&1" || true)
case "$OUT" in
    *authenticated*) bad "DENY was overridden by the blanket grant" "$OUT" ;;
    *) ok "Mary is still refused on developer-pc despite the everyone-grant" ;;
esac

OUT=$(dev bash -c "echo '$PW' | pamtester system-auth $BOB authenticate 2>&1")
case "$OUT" in
    *authenticated*) ok "the blanket grant still works for everyone else" ;;
    *) bad "the grant stopped working for Bob" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
sec "The safety rule still holds"

for CTR_NAME in "$ACC_CTR" "$DEV_CTR"; do
    OUT=$(sudo -n podman exec "$CTR_NAME" bash -c "echo 'local-admin-pw-1' | pamtester system-auth localadmin authenticate 2>&1" || true)
    case "$OUT" in
        *authenticated*) ok "local administrator can still sign in on $CTR_NAME" ;;
        *) bad "LOCKOUT on $CTR_NAME" "$OUT" ;;
    esac
done

# ---------------------------------------------------------------------------
sec "Clean up"

acc tuxdom leave >/dev/null 2>&1
dev tuxdom leave >/dev/null 2>&1
rpc services/Computers remove ",\"computerId\":$ACC_CID" >/dev/null
rpc services/Computers remove ",\"computerId\":$DEV_CID" >/dev/null

# Delete this run's rules BEFORE the computer groups they name.  The server
# refuses to delete a group an access rule still references -- correctly, since
# that would change what the rule grants without the rule appearing to change --
# so removing the rules first is the only order that actually cleans up.
for RID in $(rpc services/Access list "" | tr '{' '\n' | sed -n 's/.*"ruleId":\([0-9]*\).*/\1/p'); do
    rpc services/Access delete ",\"ruleId\":$RID" >/dev/null
done
rpc services/ComputerGroups delete ",\"computerGroupId\":$ACC_CGID" >/dev/null 2>&1
rpc services/ComputerGroups delete ",\"computerGroupId\":$DEV_CGID" >/dev/null 2>&1

# Verify the cleanup actually worked rather than assuming it did.
LEFT=$(rpc services/ComputerGroups list "" | grep -c "Computers $S" || true)
[ "$LEFT" = "0" ] && ok "computer groups removed" || bad "computer groups left behind ($LEFT)"
rpc services/Users delete ",\"userId\":$MARY_ID" >/dev/null
rpc services/Users delete ",\"userId\":$BOB_ID" >/dev/null
ok "test fixtures removed"

echo
echo "======================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================"
[ "$FAIL" -eq 0 ]
