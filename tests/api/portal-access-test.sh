#!/usr/bin/env bash
#
# An ordinary employee can sign in, and can reach nothing but their own things.
#
# Two halves, and the second matters more than the first.
#
# THE GAP.  Console sign-in used to require an administrator account, which made
# the self-service portal unreachable by everybody it was built for.  Section
# 9.2 has employees registering their own SSH keys precisely so that an
# administrator is not in the loop; the only door required being one.
#
# THE HAZARD IN FIXING IT.  Fifty of the hundred-odd service methods carry no
# role check, because "has a session" meant "is an administrator" and a check
# would have been redundant.  Simply dropping the requirement would have handed
# every employee the entire directory -- every user, group, computer, access
# rule, and the audit log.  So the fix was an allow-list on the request path,
# and this suite is mostly about proving that the list holds.
#
# It signs in as a real non-administrator and tries the administrative methods
# for real.  A test that only checked "the portal works" would pass just as well
# against a server with no authorization at all, which is the failure it is here
# to prevent.
#
# Usage:  tests/api/portal-access-test.sh [base-url]
#
set -uo pipefail

BASE="${1:-http://localhost:8001}"
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"
EMP_PW="ZzEmployee!9137xK"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
call() {   # call <uuid> <class> <method> <extra-json>
    curl -sk --max-time 60 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"
}
worked() { printf '%s' "$1" | grep -q '"_Success":true'; }

echo "======================================================================"
echo "  The self-service portal, and what it cannot reach  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

AUUID=$(json "$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}")" uuid)
[ -n "$AUUID" ] && ok "an administrator signed in" || { bad "could not sign in as administrator"; exit 1; }

#  Leftovers from an interrupted run.
OLD=$(call "$AUUID" services/Users list ',"search":"zzemployee"' | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for u in d.get('users',[]):
    if u.get('username','').startswith('zzemployee'): print(u['userId'])")
for I in $OLD; do call "$AUUID" services/Users delete ",\"userId\":$I" >/dev/null 2>&1; done

R=$(call "$AUUID" services/Users create ",\"username\":\"zzemployee\",\"displayName\":\"Zz Employee\",\"password\":\"$EMP_PW\"")
EMP_ID=$(printf '%s' "$R" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
[ -n "$EMP_ID" ] && ok "an ordinary employee account exists (id $EMP_ID)" || { bad "could not create the employee" "$R"; exit 1; }

cleanup() { call "$AUUID" services/Users delete ",\"userId\":$EMP_ID" >/dev/null 2>&1; }
trap cleanup EXIT

#  No admin flag, no roles.  This is a plain member of staff.
printf '%s' "$(call "$AUUID" services/Users get ",\"userId\":$EMP_ID")" | grep -q '"isAdmin":false' \
    && ok "and is not an administrator" || bad "the probe account is an administrator; the rest proves nothing"

sec "The gap: can they get in at all?"

LR=$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
     -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"zzemployee\",\"password\":\"$EMP_PW\"}")
EUUID=$(json "$LR" uuid)
[ -n "$EUUID" ] && ok "an ordinary employee can sign in" \
                || { bad "an employee still cannot sign in" "$(printf '%s' "$LR" | head -c 200)"; exit 1; }
printf '%s' "$LR" | grep -q '"isAdmin":false' \
    && ok "and the response says plainly that they are not an administrator" \
    || bad "the sign-in response does not distinguish an employee from an administrator"

#  The browser does not use services/Mfa -- it posts to the framework's own
#  Login.  Both doors have to let an employee through, and they are separate
#  pieces of code: the second one had its own copy of the administrators-only
#  rule.
BR=$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
     -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"zzemployee\",\"password\":\"$EMP_PW\"}")
BUUID=$(json "$BR" uuid)
[ -n "$BUUID" ] && ok "and can sign in through the door the browser actually uses" \
                || bad "the browser's login path still refuses an employee" "$(printf '%s' "$BR" | head -c 200)"
printf '%s' "$BR" | grep -q '"isAdmin":false' \
    && ok "which also reports that they are not an administrator" \
    || bad "the browser login response does not report isAdmin"

sec "What they may do: their own account, and nothing that names anybody else"

R=$(call "$EUUID" services/Profile me "")
worked "$R" && ok "they can read their own profile" || bad "Profile.me refused" "$R"
printf '%s' "$R" | grep -q 'zzemployee' && ok "and it is their profile, not somebody else's" || bad "Profile.me returned the wrong person"

worked "$(call "$EUUID" services/SshKeys mine "")" \
    && ok "they can list their own SSH keys" || bad "SshKeys.mine refused"

KEY="ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHZzcHJvYmVrZXkxMjM0NTY3ODkwYWJjZGVmZ2hpamts zz@probe"
R=$(call "$EUUID" services/SshKeys add ",\"label\":\"probe\",\"key\":\"$KEY\"")
if worked "$R" && ! printf '%s' "$R" | grep -q '"ok":false'; then
    ok "they can register their own SSH key -- the thing section 9.2 asks for"
else
    bad "an employee still cannot register a key" "$(printf '%s' "$R" | head -c 200)"
fi

worked "$(call "$EUUID" services/Profile sessions "")"      && ok "they can see their own sessions"       || bad "Profile.sessions refused"
worked "$(call "$EUUID" services/Profile loginHistory "")"  && ok "and their own sign-in history"          || bad "Profile.loginHistory refused"
worked "$(call "$EUUID" services/Mfa status "")"            && ok "and the state of their second factor"   || bad "Mfa.status refused"
worked "$(call "$EUUID" services/Applications launcher "")" && ok "and the applications they may open"     || bad "Applications.launcher refused"

sec "What they may NOT do: the methods with no role check of their own"

#  Every one of these is a real method that answers a real question about the
#  organization, and NONE of them carries an AdminRoles check -- they were safe
#  only because an employee could not get a session.  This is the section that
#  fails loudly if the allow-list is ever inverted or bypassed.
refuse() {  # refuse <class> <method> <extra> <description>
    local R
    R=$(call "$EUUID" "$1" "$2" "$3")
    if worked "$R"; then
        bad "an employee could call $1.$2 -- $4" "$(printf '%s' "$R" | head -c 160)"
    else
        ok "an employee cannot $4"
    fi
}
refuse services/Users        list        ''               "list the user directory"
refuse services/Groups       list        ''               "list every group"
refuse services/Computers    list        ''               "list every computer"
refuse services/Access       list        ''               "read every access rule"
refuse services/Audit        search      ',"limit":5'     "read the audit log"
refuse services/Dashboard    summary     ''               "read the administrative dashboard"
refuse services/Inventory    search      ''               "search the hardware inventory"
refuse services/Policies     list        ''               "read the policy list"
refuse services/ComputerGroups list      ''               "list computer groups"
refuse services/AgentUpdates status      ''               "read the agent rollout state"
refuse services/Computers listEnrollmentCodes '' "see which enrollment codes are outstanding"

sec "And not the administrator half of services they DO use"

#  The dangerous case: a service an employee legitimately touches, whose other
#  methods act on somebody else.  Allowing a class rather than a method would
#  hand these over with it.
refuse services/SshKeys forUser    ",\"userId\":$EMP_ID"                 "read another person's keys through SshKeys.forUser"
refuse services/SshKeys setEnabled ",\"userId\":$EMP_ID,\"enabled\":true" "switch SSH access on through SshKeys.setEnabled"
refuse services/Mfa      statusForUser ",\"userId\":$EMP_ID"             "inspect another person's second factor"
refuse services/Mfa      disable    ",\"userId\":$EMP_ID"                "disable another person's second factor"
refuse services/Users    create     ',"username":"zzsneak","displayName":"S","password":"Xy!9137xKqq"' \
                                                                         "create a user"
refuse services/Roles    assign     ",\"userId\":$EMP_ID,\"role\":\"SYSTEM_ADMINISTRATOR\"" \
                                                                         "grant themselves an administrator role"

sec "The refusal is legible"

R=$(call "$EUUID" services/Users list '')
printf '%s' "$R" | grep -qi "not something your account can do" \
    && ok "the refusal says what happened, in a sentence" \
    || bad "the refusal message is missing or unclear" "$(printf '%s' "$R" | head -c 160)"

sec "The session survives the framework's re-validation"

#  Kiss re-checks every session roughly every two minutes, through a SECOND
#  piece of code that had its own copy of the administrators-only rule.  With
#  that copy left in place an employee could sign in, use the portal, and be
#  thrown out a couple of minutes later for no stated reason -- which is the
#  kind of defect that survives every fast test and none of the real use.
#
#  So this waits.  It is the slowest check in the suite and the only one that
#  could have caught it.
echo "  ... waiting 150s for the re-validation window"
sleep 150
R=$(call "$EUUID" services/Profile me "")
if worked "$R"; then
    ok "the employee's session is still good after the re-validation window"
else
    bad "the employee was signed out by the periodic re-validation" \
        "$(printf '%s' "$R" | head -c 160)"
fi

sec "Administrators are unaffected"

worked "$(call "$AUUID" services/Users list '')" \
    && ok "an administrator can still read the directory" || bad "the authorizer broke administrator access"
worked "$(call "$AUUID" services/Groups list '')" \
    && ok "and still list groups" || bad "the authorizer broke Groups.list"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
