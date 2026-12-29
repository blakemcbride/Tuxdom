#!/usr/bin/env bash
#
# Section 5.1: what somebody is allowed to sign in with.
#
#     Authentication policy:
#         (x) Password allowed
#         ( ) Password + MFA required
#         ( ) Passkey preferred
#         ( ) Passkey required
#
# and, the plan is explicit, applicable per group: "Administrators: passkey or
# password + MFA required.  Employees: password allowed."
#
# The setting that matters most is PASSKEY_REQUIRED, because it genuinely
# refuses a correct password.  A policy that failed open would be decoration; a
# policy that can be set on people who have no passkey is a way to lock an
# organization out of its own console.  Both are asserted here.
#
# Usage:  TUX_ADMIN_PW=... tests/api/auth-policy-test.sh [base-url]
#
set -uo pipefail

BASE="${1:-http://localhost:8701}"
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"
PW='ZzAuthPol!9137xK'

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec() { echo; echo "== $1"; }

json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
rpc()  { curl -sk --max-time 60 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
              -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"; }
login(){ curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
              -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$1\",\"password\":\"$2\"}"; }

echo "======================================================================"
echo "  What people may sign in with  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }
UUID=$(json "$(login "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

for U in $(rpc "$UUID" services/Users list ',"search":"zzauthpol"' | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for u in d.get('users',[]):
    if u.get('username','').startswith('zzauthpol'): print(u['userId'])"); do
    rpc "$UUID" services/Users delete ",\"userId\":$U" >/dev/null 2>&1
done
for G in $(rpc "$UUID" services/Groups list ',"search":"zzauthpol"' | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for g in d.get('groups',[]):
    if g.get('name','').startswith('zzauthpol'): print(g['groupId'])"); do
    rpc "$UUID" services/Mfa setGroupAuthPolicy ",\"groupId\":$G,\"policy\":\"\"" >/dev/null 2>&1
    rpc "$UUID" services/Groups delete ",\"groupId\":$G" >/dev/null 2>&1
done

UID1=$(rpc "$UUID" services/Users create ",\"username\":\"zzauthpol\",\"displayName\":\"Zz Pol\",\"password\":\"$PW\"" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
GID=$(rpc "$UUID" services/Groups create ',"name":"zzauthpolgrp","description":"probe"' | sed -n 's/.*"groupId":\([0-9]*\).*/\1/p')
[ -n "$UID1" ] && [ -n "$GID" ] && ok "a probe employee and group exist" || { bad "setup failed"; exit 1; }
rpc "$UUID" services/Groups setMembership ",\"groupId\":$GID,\"userId\":$UID1,\"member\":true" >/dev/null

cleanup() {
    rpc "$UUID" services/Mfa setGroupAuthPolicy ",\"groupId\":$GID,\"policy\":\"\"" >/dev/null 2>&1
    rpc "$UUID" services/Users delete ",\"userId\":$UID1" >/dev/null 2>&1
    rpc "$UUID" services/Groups delete ",\"groupId\":$GID" >/dev/null 2>&1
}
trap cleanup EXIT

sec "The default lets people in"

EU=$(json "$(login zzauthpol "$PW")" uuid)
[ -n "$EU" ] && ok "a password works under the default policy" || bad "the probe could not sign in"
R=$(rpc "$EU" services/Mfa myAuthPolicy "")
printf '%s' "$R" | grep -q '"passwordAllowed":true' \
    && ok "and the person is told their password is allowed" || bad "myAuthPolicy is wrong" "$R"

sec "Requiring a passkey of people who have none is refused"

#  The safety catch.  Without it this setting is a way to lock an organization
#  out of its own console with one click and no warning.
R=$(rpc "$UUID" services/Mfa setGroupAuthPolicy ",\"groupId\":$GID,\"policy\":\"PASSKEY_REQUIRED\"")
if printf '%s' "$R" | grep -q '"_Success":false'; then
    ok "setting 'passkey required' on a group with no passkeys is refused"
    printf '%s' "$R" | grep -qi "zzauthpol" \
        && ok "and it names who would have been locked out" \
        || bad "the refusal does not say who is affected" "$R"
else
    bad "a group with no passkeys was set to require one" "$R"
fi

sec "Password + MFA required, per group"

R=$(rpc "$UUID" services/Mfa setGroupAuthPolicy ",\"groupId\":$GID,\"policy\":\"PASSWORD_MFA\"")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "a group can be set to require a password and a second factor" \
    || bad "could not set PASSWORD_MFA" "$R"

R=$(rpc "$EU" services/Mfa status "")
printf '%s' "$R" | grep -q '"required":true' \
    && ok "and the member is now told a second factor is required" \
    || bad "the policy did not reach the member" "$R"

R=$(rpc "$UUID" services/Mfa authPolicy "")
printf '%s' "$R" | grep -q 'zzauthpolgrp' \
    && ok "the policy is readable back, per group" || bad "the group policy is not listed" "$R"

sec "Clearing it puts things back"

R=$(rpc "$UUID" services/Mfa setGroupAuthPolicy ",\"groupId\":$GID,\"policy\":\"\"")
printf '%s' "$R" | grep -q '"_Success":true' && ok "a group's policy can be cleared" || bad "could not clear"
R=$(rpc "$EU" services/Mfa status "")
printf '%s' "$R" | grep -q '"required":false' \
    && ok "and the requirement is lifted with it" || bad "the requirement outlived the policy" "$R"

sec "Only the right administrators may change it"

R=$(rpc "$EU" services/Mfa setGroupAuthPolicy ",\"groupId\":$GID,\"policy\":\"PASSWORD_MFA\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "an ordinary employee cannot set an authentication policy" \
    || bad "an employee changed the authentication policy" "$R"

sec "An unknown policy name is refused"

R=$(rpc "$UUID" services/Mfa setGroupAuthPolicy ",\"groupId\":$GID,\"policy\":\"WHATEVER\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a policy name this server does not know is refused" \
    || bad "an unknown policy was accepted" "$R"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
