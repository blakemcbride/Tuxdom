#!/usr/bin/env bash
#
# Software installation policy: the catalogue, the union rule, and the refusals.
#
# Version 2 plan sections 18 to 20.  Three claims carry this phase:
#
#   - an administrator works with LOGICAL names (section 18), so the server must
#     know that "openjdk-21" is two different package names on two distributions
#     -- a policy that reaches a mixed fleet is otherwise silently half-applied;
#   - software inherits by UNION, not by override.  "All computers: Firefox" and
#     "Developers: git" must produce both.  Settings override; lists do not, and
#     getting this wrong drops one of them with nothing to see on either screen;
#   - the never-remove list is enforced HERE as well as on the machine, so a
#     policy that would make computers unreachable is refused when it is written
#     rather than when it has already been applied to the fleet.
#
# Usage:  tests/api/software-test.sh [base-url]
#
set -uo pipefail

BASE="${1:-http://localhost:8701}"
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

#  The disposition and origin of one piece of software, from the effective view.
eff_sw() {   # eff_sw <uuid> <computerId> <name>
    rpc "$1" services/Policies effective ",\"computerId\":$2" | python3 -c "
import json,sys
name=sys.argv[1].lower()
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for s in d.get('software',[]):
    if s.get('name','').lower()==name:
        print('%s|%s|%s|%s' % (s.get('disposition'), s.get('source'), s.get('level'), s.get('packageName')))
" "$3"
}

echo "======================================================================"
echo "  Software installation policy  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(login_as "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

#  Leftovers from an interrupted run.  Repeatability is not optional: a test
#  that only passes on a clean database is a test that stops being run.
for n in ZzSwAll ZzSwGroup ZzSwMachine; do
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
[ -n "$CID" ] && ok "found a computer to resolve software for (id $CID)" \
              || { bad "no computers enrolled; this test needs one"; exit 1; }

sec "Logical names, and what they mean on each distribution"

R=$(rpc "$UUID" services/Policies softwareCatalog "")
printf '%s' "$R" | grep -q '"name":"openjdk-21"' \
    && ok "the catalogue offers logical names" \
    || bad "no software catalogue" "$(printf '%s' "$R" | head -c 200)"

FED=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for s in d.get('software',[]):
    if s.get('name')=='openjdk-21': print(s.get('fedora')+' '+s.get('debian'))
")
[ "$FED" = "java-21-openjdk-devel openjdk-21-jdk" ] \
    && ok "and says what each one is actually called: $FED" \
    || bad "the per-distribution names are wrong" "got '$FED'"

R=$(rpc "$UUID" services/Policies create ",\"name\":\"ZzSwAll\",\"description\":\"probe\"")
P1=$(printf '%s' "$R" | sed -n 's/.*"policyId":\([0-9]*\).*/\1/p')
[ -n "$P1" ] && ok "a policy can be created" || { bad "could not create a policy"; exit 1; }

sec "What must never be removed is refused when it is written"

for PKG in openssh-server systemd sudo tuxdom-client; do
    R=$(rpc "$UUID" services/Policies setSoftware ",\"policyId\":$P1,\"name\":\"$PKG\",\"disposition\":\"PROHIBITED\"")
    printf '%s' "$R" | grep -q '"_Success":false' \
        && ok "prohibiting $PKG is refused" \
        || bad "$PKG was accepted as prohibited -- this would make computers unreachable"
done

#  The same package, requested by its logical name rather than the raw one.
R=$(rpc "$UUID" services/Policies setSoftware ",\"policyId\":$P1,\"name\":\"OPENSSH-SERVER\",\"disposition\":\"PROHIBITED\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and the check is not defeated by capitalisation" \
    || bad "OPENSSH-SERVER was accepted"

R=$(rpc "$UUID" services/Policies setSoftware ",\"policyId\":$P1,\"name\":\"git; rm -rf /\",\"disposition\":\"REQUIRED\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a name that is not a package name is refused" \
    || bad "a shell-shaped name was accepted"

#  Prohibiting something harmless must still work, or the feature is useless.
R=$(rpc "$UUID" services/Policies setSoftware ",\"policyId\":$P1,\"name\":\"telnet\",\"disposition\":\"PROHIBITED\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && bad "telnet could not be prohibited -- the safety check is too broad" \
    || ok "telnet, the plan's own example, can be prohibited"

sec "Software inherits by union, not by override"

rpc "$UUID" services/Policies setSoftware ",\"policyId\":$P1,\"name\":\"firefox\",\"disposition\":\"REQUIRED\"" >/dev/null
rpc "$UUID" services/Policies assign ",\"policyId\":$P1,\"targetType\":\"ALL_COMPUTERS\"" >/dev/null

E=$(eff_sw "$UUID" "$CID" firefox)
[ "${E%%|*}" = "REQUIRED" ] && ok "an organization-wide policy requires Firefox ($E)" \
                            || bad "the organization-wide entry did not apply" "got '$E'"

GID=$(rpc "$UUID" services/ComputerGroups list "" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
gs=d.get('groups',[]) or d.get('computerGroups',[])
for g in gs:
    if g.get('name')=='ZzSwProbe': print(g.get('computerGroupId','')); break
")
if [ -z "$GID" ]; then
    R=$(rpc "$UUID" services/ComputerGroups create ",\"name\":\"ZzSwProbe\",\"description\":\"software test\"")
    GID=$(printf '%s' "$R" | sed -n 's/.*"computerGroupId":\([0-9]*\).*/\1/p')
fi
[ -n "$GID" ] || { bad "could not make a computer group; the union rule cannot be checked"; }

if [ -n "$GID" ]; then
    rpc "$UUID" services/ComputerGroups setMembership ",\"computerGroupId\":$GID,\"computerId\":$CID,\"member\":true" >/dev/null 2>&1
    R=$(rpc "$UUID" services/Policies create ",\"name\":\"ZzSwGroup\"")
    P2=$(printf '%s' "$R" | sed -n 's/.*"policyId":\([0-9]*\).*/\1/p')
    rpc "$UUID" services/Policies setSoftware ",\"policyId\":$P2,\"name\":\"git\",\"disposition\":\"REQUIRED\"" >/dev/null
    rpc "$UUID" services/Policies assign ",\"policyId\":$P2,\"targetType\":\"COMPUTER_GROUP\",\"targetId\":$GID" >/dev/null

    G=$(eff_sw "$UUID" "$CID" git)
    F=$(eff_sw "$UUID" "$CID" firefox)
    [ "${G%%|*}" = "REQUIRED" ] && ok "a group policy adds git ($G)" \
                               || bad "the group entry did not apply" "got '$G'"
    #  THE point of this file.  If software resolved like a setting, the more
    #  specific group policy would have replaced the organization-wide one and
    #  Firefox would have vanished with nothing to indicate it.
    [ "${F%%|*}" = "REQUIRED" ] \
        && ok "and Firefox SURVIVES it -- lists union, they do not override" \
        || bad "the group policy replaced the organization-wide list instead of adding to it" "firefox: '$F'"
fi

sec "A genuine conflict is settled by the more specific policy"

R=$(rpc "$UUID" services/Policies create ",\"name\":\"ZzSwMachine\"")
P3=$(printf '%s' "$R" | sed -n 's/.*"policyId":\([0-9]*\).*/\1/p')
rpc "$UUID" services/Policies setSoftware ",\"policyId\":$P3,\"name\":\"firefox\",\"disposition\":\"PROHIBITED\"" >/dev/null
rpc "$UUID" services/Policies assign ",\"policyId\":$P3,\"targetType\":\"COMPUTER\",\"targetId\":$CID" >/dev/null

E=$(eff_sw "$UUID" "$CID" firefox)
[ "${E%%|*}" = "PROHIBITED" ] \
    && ok "required organization-wide but prohibited on this computer: the computer wins ($E)" \
    || bad "the conflict was not settled by the most specific policy" "got '$E'"
printf '%s' "$E" | grep -q "ZzSwMachine|COMPUTER" \
    && ok "with the policy and level both named, so nobody has to guess" \
    || bad "origin or level missing" "$E"

sec "The view speaks the computer's own vocabulary"

rpc "$UUID" services/Policies setSoftware ",\"policyId\":$P1,\"name\":\"openjdk-21\",\"disposition\":\"REQUIRED\"" >/dev/null
E=$(eff_sw "$UUID" "$CID" openjdk-21)
PKG="${E##*|}"
[ -n "$PKG" ] && [ "$PKG" != "openjdk-21" ] \
    && ok "openjdk-21 resolves to this computer's package name ($PKG)" \
    || bad "the effective view did not resolve the package name" "got '$E'"

sec "Removing an entry says nothing, rather than saying the opposite"

rpc "$UUID" services/Policies setSoftware ",\"policyId\":$P1,\"name\":\"firefox\",\"disposition\":null" >/dev/null
R=$(rpc "$UUID" services/Policies list "" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for p in d.get('policies',[]):
    if p.get('name')=='ZzSwAll':
        print(','.join(s.get('name','') for s in p.get('software',[])))
")
printf '%s' "$R" | grep -q "firefox" \
    && bad "firefox is still in the policy after being cleared" "$R" \
    || ok "a cleared entry is gone from the policy (left: ${R:-nothing})"

sec "Clean up"
for P in "${P3:-}" "${P2:-}" "${P1:-}"; do
    [ -n "$P" ] && rpc "$UUID" services/Policies remove ",\"policyId\":$P" >/dev/null 2>&1
done
[ -n "${GID:-}" ] && rpc "$UUID" services/ComputerGroups delete ",\"computerGroupId\":$GID" >/dev/null 2>&1
LEFT=$(rpc "$UUID" services/Policies list "" | grep -c "ZzSwAll\|ZzSwGroup\|ZzSwMachine" || true)
[ "$LEFT" = "0" ] && ok "probe policies removed" || bad "probe policies remain"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
