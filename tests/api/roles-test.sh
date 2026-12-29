#!/usr/bin/env bash
#
# Predefined administrator roles.
#
# Version 2 plan section 30: four fixed roles, and explicitly no general
# permission editor.  What each role may do lives in
# com.tuxdom.auth.AdminRoles, so this test checks the thing that matters
# operationally -- that a role which "cannot modify server settings" actually
# cannot, at the service rather than in a screen that hides a button.
#
# The upgrade rule is the other half.  Before roles existed, is_admin was the
# whole model, and introducing roles without care would leave every existing
# administrator holding a boolean that no longer means anything -- unable to do
# anything, including grant themselves the role that would fix it.
#
# Usage:  tests/api/roles-test.sh [base-url]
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

login_as() {   # login_as <user> <password>
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$1\",\"password\":\"$2\"}"
}

rpc() {   # rpc <uuid> <class> <method> <extra-json>
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"
}

echo "======================================================================"
echo "  Administrator roles  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

sec "The existing administrator kept their rights across the upgrade"

LOGIN=$(login_as "$ADMIN" "$ADMIN_PW")
UUID=$(json "$LOGIN" uuid)
[ -n "$UUID" ] && ok "the first administrator can still sign in" \
               || { bad "could not sign in" "$(printf '%s' "$LOGIN" | head -c 200)"; exit 1; }

R=$(rpc "$UUID" services/Roles mine "")
printf '%s' "$R" | grep -q "SYSTEM_ADMINISTRATOR" \
    && ok "and holds the System Administrator role" \
    || bad "the upgrade did not preserve administrator rights" "$(printf '%s' "$R" | head -c 200)"

R=$(rpc "$UUID" services/Settings update ",\"key\":\"stale_computer_days\",\"value\":\"7\"")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "a System Administrator can change server settings" \
    || bad "a System Administrator was refused" "$(printf '%s' "$R" | head -c 200)"

sec "A User Administrator cannot change server settings"

PW='role-probe-password-1'
R=$(rpc "$UUID" services/Users create ",\"username\":\"roleprobe\",\"displayName\":\"Role Probe\",\"email\":\"roleprobe@example.test\",\"password\":\"$PW\"")
PROBE_ID=$(printf '%s' "$R" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
[ -n "$PROBE_ID" ] && ok "created a probe account" \
                   || bad "could not create the probe" "$(printf '%s' "$R" | head -c 200)"

R=$(rpc "$UUID" services/Roles assign ",\"userId\":$PROBE_ID,\"role\":\"USER_ADMINISTRATOR\"")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "gave it the User Administrator role" \
    || bad "could not assign the role" "$(printf '%s' "$R" | head -c 200)"

LOGIN=$(login_as roleprobe "$PW")
PUUID=$(json "$LOGIN" uuid)
[ -n "$PUUID" ] && ok "the User Administrator can sign in" \
               || bad "the User Administrator could not sign in" "$(printf '%s' "$LOGIN" | head -c 200)"

#  The rule from section 30, checked at the service.
R=$(rpc "$PUUID" services/Settings update ",\"key\":\"stale_computer_days\",\"value\":\"9\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and is refused when changing a server setting" \
    || bad "a User Administrator changed a server setting" "$(printf '%s' "$R" | head -c 200)"
printf '%s' "$R" | grep -qi "System Administrator" \
    && ok "and the refusal names the role that would be needed" \
    || bad "the refusal does not say what is needed"

#  ...and the setting really did not move.  A refusal that still writes is worse
#  than no check at all.
R=$(rpc "$UUID" services/Settings list "")
printf '%s' "$R" | grep -q '"value":"7"' \
    && ok "the setting is unchanged, so the refusal was real" \
    || bad "the value changed despite the refusal"

sec "A User Administrator cannot modify an administrator"

R=$(rpc "$PUUID" services/Users setEnabled ",\"userId\":1,\"enabled\":false")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "disabling an administrator is refused" \
    || bad "a User Administrator disabled an administrator" "$(printf '%s' "$R" | head -c 200)"

sec "An Auditor can look and not touch"

R=$(rpc "$UUID" services/Roles assign ",\"userId\":$PROBE_ID,\"role\":\"AUDITOR\",\"replace\":true")
printf '%s' "$R" | grep -q '"_Success":true' && ok "changed the probe to Auditor" || bad "could not change role"

LOGIN=$(login_as roleprobe "$PW")
AUUID=$(json "$LOGIN" uuid)
R=$(rpc "$AUUID" services/Users list "")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "an Auditor can read the user list" \
    || bad "an Auditor could not read" "$(printf '%s' "$R" | head -c 200)"

R=$(rpc "$AUUID" services/Users create ",\"username\":\"auditorprobe\",\"displayName\":\"x\",\"email\":\"x@example.test\",\"password\":\"whatever-1234\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and cannot create a user" \
    || bad "an Auditor created a user" "$(printf '%s' "$R" | head -c 200)"

sec "Enrollment codes: an auditor may look, and may not act"

#  An outstanding enrollment code is a pending grant of membership in this
#  organization.  Reading the list is an auditor's job; creating and revoking
#  change who may join, and are not.  The three methods used to sit on two
#  different sides of that line by accident -- create and revoke were guarded,
#  and the list had no check at all.
R=$(rpc "$AUUID" services/Computers listEnrollmentCodes "")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "an Auditor can see which enrollment codes are outstanding" \
    || bad "an Auditor cannot see outstanding enrollment codes" "$(printf '%s' "$R" | head -c 200)"

#  And what they see must not be a credential.  The plaintext exists only in the
#  response to createEnrollmentCode; the database holds a hash.
printf '%s' "$R" | grep -q '"code"' \
    && bad "the list returned an enrollment code itself, not just its metadata" \
    || ok "and the list carries no code, only who created it and when"

R=$(rpc "$AUUID" services/Computers createEnrollmentCode ',"note":"auditor probe"')
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and cannot mint a new one" \
    || bad "an Auditor created an enrollment code" "$(printf '%s' "$R" | head -c 200)"

R=$(rpc "$AUUID" services/Computers revokeEnrollmentCode ',"codeId":1')
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and cannot revoke one" \
    || bad "an Auditor revoked an enrollment code" "$(printf '%s' "$R" | head -c 200)"

#  A User Administrator holds VIEW too, so they can read the list as well.  The
#  role-less case -- an ordinary employee -- is asserted in
#  tests/api/portal-access-test.sh, where such an account exists.
R=$(rpc "$PUUID" services/Computers listEnrollmentCodes "")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "as can a User Administrator, who also holds VIEW" \
    || bad "VIEW did not admit a User Administrator" "$(printf '%s' "$R" | head -c 200)"

sec "Clean up"
R=$(rpc "$UUID" services/Users delete ",\"userId\":$PROBE_ID")
printf '%s' "$R" | grep -q '"_Success":true' && ok "probe account removed" || bad "could not remove the probe"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
