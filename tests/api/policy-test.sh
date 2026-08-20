#!/usr/bin/env bash
#
# Computer policies: the catalogue, assignment, and inheritance.
#
# Version 2 plan sections 11 to 15.  Two claims carry the phase:
#
#   - policies are composed from a FIXED catalogue (section 11: they "must not
#     become a general-purpose configuration language"), so a setting the server
#     does not know about cannot be introduced from the console;
#   - the more specific assignment wins (section 14), and the console shows the
#     administrator where each value came from (section 15), so nobody has to
#     calculate inherited policy by hand.
#
# The inheritance check builds all three levels at once and asserts each one
# overrides the last, because precedence that is only tested one level at a time
# is precedence that has never been tested.
#
# Usage:  tests/api/policy-test.sh [base-url]
#
set -uo pipefail

BASE="${1:-http://localhost:8001}"
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }

login_as() {
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$1\",\"password\":\"$2\"}"
}
rpc() {
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"
}

#  The value and origin of one setting, from the effective-policy view.
effective() {   # effective <uuid> <computerId> <key>
    rpc "$1" services/Policies effective ",\"computerId\":$2" | python3 -c "
import json,sys
key=sys.argv[1]
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for s in d.get('settings',[]):
    if s.get('key')==key:
        print('%s|%s|%s' % (s.get('value'), s.get('source'), s.get('level')))
" "$3"
}

echo "======================================================================"
echo "  Computer policies  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(login_as "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

#  Leftovers from an interrupted run.
for n in ZzOrgWide ZzGroupWide ZzMachine; do
    ID=$(rpc "$UUID" services/Policies list "" | python3 -c "
import json,sys
n=sys.argv[1]
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for p in d.get('policies',[]):
    if p.get('name')==n: print(p.get('policyId',''))
" "$n")
    [ -n "$ID" ] && rpc "$UUID" services/Policies remove ",\"policyId\":$ID" >/dev/null 2>&1
done

CID=$(rpc "$UUID" services/Computers list "" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
cs=d.get('computers',[])
print(cs[0].get('computerId','') if cs else '')
")
[ -n "$CID" ] && ok "found a computer to resolve policy for (id $CID)" \
              || { bad "no computers enrolled; this test needs one"; exit 1; }

sec "The catalogue is fixed"

R=$(rpc "$UUID" services/Policies catalog "")
printf '%s' "$R" | grep -q '"key":"screenLockMinutes"' \
    && ok "the catalogue lists the settings a policy may contain" \
    || bad "no catalogue" "$(printf '%s' "$R" | head -c 200)"
printf '%s' "$R" | grep -q '"enforced":false' \
    && ok "and marks the ones no agent applies yet, rather than implying they all work" \
    || bad "nothing distinguishes enforced settings from unenforced ones"

R=$(rpc "$UUID" services/Policies create ",\"name\":\"ZzOrgWide\",\"description\":\"probe\"")
P1=$(printf '%s' "$R" | sed -n 's/.*"policyId":\([0-9]*\).*/\1/p')
[ -n "$P1" ] && ok "a policy can be created" || bad "could not create a policy" "$(printf '%s' "$R" | head -c 200)"

R=$(rpc "$UUID" services/Policies setSetting ",\"policyId\":$P1,\"key\":\"notASetting\",\"value\":\"7\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a setting outside the catalogue is refused -- no configuration language" \
    || bad "an unknown setting was accepted"

R=$(rpc "$UUID" services/Policies setSetting ",\"policyId\":$P1,\"key\":\"screenLockMinutes\",\"value\":\"soon\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and a value of the wrong shape is refused" || bad "a non-numeric value was accepted"

sec "The more specific assignment wins"

rpc "$UUID" services/Policies setSetting ",\"policyId\":$P1,\"key\":\"screenLockMinutes\",\"value\":\"30\"" >/dev/null
rpc "$UUID" services/Policies assign ",\"policyId\":$P1,\"targetType\":\"ALL_COMPUTERS\"" >/dev/null

E=$(effective "$UUID" "$CID" screenLockMinutes)
[ "${E%%|*}" = "30" ] && ok "an organization-wide policy sets the value ($E)" \
                      || bad "the organization-wide value did not apply" "got '$E'"
printf '%s' "$E" | grep -q "ZzOrgWide" && ok "and the view says which policy it came from" \
                                       || bad "the origin is not reported"

#  A group the computer is actually in.  Created here rather than borrowed,
#  because precedence tested at two of its three levels is precedence that has
#  not been tested -- and on a server with no computer groups the middle level
#  would silently be skipped, which is exactly what happened the first time.
GID=$(rpc "$UUID" services/ComputerGroups list "" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
gs=d.get('groups',[]) or d.get('computerGroups',[])
for g in gs:
    if g.get('name')=='ZzPolicyProbe': print(g.get('computerGroupId','')); break
")
if [ -z "$GID" ]; then
    R=$(rpc "$UUID" services/ComputerGroups create ",\"name\":\"ZzPolicyProbe\",\"description\":\"policy test\"")
    GID=$(printf '%s' "$R" | sed -n 's/.*"computerGroupId":\([0-9]*\).*/\1/p')
fi
if [ -n "$GID" ]; then
    rpc "$UUID" services/ComputerGroups setMembership ",\"computerGroupId\":$GID,\"computerId\":$CID,\"member\":true" >/dev/null 2>&1
    R=$(rpc "$UUID" services/Policies create ",\"name\":\"ZzGroupWide\"")
    P2=$(printf '%s' "$R" | sed -n 's/.*"policyId":\([0-9]*\).*/\1/p')
    rpc "$UUID" services/Policies setSetting ",\"policyId\":$P2,\"key\":\"screenLockMinutes\",\"value\":\"20\"" >/dev/null
    rpc "$UUID" services/Policies assign ",\"policyId\":$P2,\"targetType\":\"COMPUTER_GROUP\",\"targetId\":$GID" >/dev/null

    E=$(effective "$UUID" "$CID" screenLockMinutes)
    [ "${E%%|*}" = "20" ] && ok "a computer-group policy overrides the organization-wide one ($E)" \
                          || bad "group precedence is wrong" "got '$E'"
else
    echo "        (no computer groups here; the middle level cannot be checked)"
fi

R=$(rpc "$UUID" services/Policies create ",\"name\":\"ZzMachine\"")
P3=$(printf '%s' "$R" | sed -n 's/.*"policyId":\([0-9]*\).*/\1/p')
rpc "$UUID" services/Policies setSetting ",\"policyId\":$P3,\"key\":\"screenLockMinutes\",\"value\":\"5\"" >/dev/null
rpc "$UUID" services/Policies assign ",\"policyId\":$P3,\"targetType\":\"COMPUTER\",\"targetId\":$CID" >/dev/null

E=$(effective "$UUID" "$CID" screenLockMinutes)
[ "${E%%|*}" = "5" ] && ok "and a policy on the computer itself overrides both ($E)" \
                     || bad "computer precedence is wrong" "got '$E'"
printf '%s' "$E" | grep -q "ZzMachine|COMPUTER" && ok "with the origin and level both reported" \
                                                 || bad "origin or level missing" "$E"

sec "A setting nobody sets keeps its default"

E=$(effective "$UUID" "$CID" sshRootLogin)
[ "${E%%|*}" = "false" ] && ok "an untouched setting reports the catalogue default" \
                         || bad "the default is wrong" "got '$E'"
printf '%s' "$E" | grep -q "Default|DEFAULT" \
    && ok "and says so, rather than leaving a blank the administrator must interpret" \
    || bad "the default is not labelled as one"

sec "Clean up"
for P in "${P3:-}" "${P2:-}" "${P1:-}"; do
    [ -n "$P" ] && rpc "$UUID" services/Policies remove ",\"policyId\":$P" >/dev/null 2>&1
done
[ -n "${GID:-}" ] && rpc "$UUID" services/ComputerGroups delete ",\"computerGroupId\":$GID" >/dev/null 2>&1
LEFT=$(rpc "$UUID" services/Policies list "" | grep -c "ZzOrgWide\|ZzGroupWide\|ZzMachine" || true)
[ "$LEFT" = "0" ] && ok "probe policies removed" || bad "probe policies remain"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
