#!/usr/bin/env bash
#
# The user portal: a person's own account.
#
# Version 2 plan section 8 asks for a portal that is "deliberately small", and
# section 28 for password rules that are length and breach detection rather than
# composition requirements.
#
# The check that matters most here is the one that looks like paranoia: changing
# your own password requires your current password even though you are already
# signed in. A session left open on an unattended machine is the ordinary way an
# account is taken over, and without that requirement the takeover becomes
# permanent in one click.
#
# Usage:  tests/api/profile-test.sh [base-url]
#
set -uo pipefail

BASE="${1:-http://localhost:8001}"
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

json()  { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
jbool() { printf '%s' "$1" | grep -o "\"$2\":[a-z]*" | head -1 | cut -d: -f2; }

login_as() {
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$1\",\"password\":\"$2\"}"
}
rpc() {
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"
}

echo "======================================================================"
echo "  The user portal  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(login_as "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

# Leftovers from an interrupted run.
OLD=$(rpc "$UUID" services/Users list "" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for u in d.get('users',[]):
    if u.get('username')=='portalprobe': print(u.get('userId',''))
")
[ -n "$OLD" ] && rpc "$UUID" services/Users delete ",\"userId\":$OLD" >/dev/null 2>&1

sec "Password rules are length, not composition"

R=$(rpc "$UUID" services/Settings update ",\"key\":\"password_min_length\",\"value\":\"14\"")
printf '%s' "$R" | grep -q '"_Success":true' && ok "the minimum length is a setting" \
                                             || bad "could not set the minimum length"

R=$(rpc "$UUID" services/Settings update ",\"key\":\"password_min_length\",\"value\":\"4\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a minimum below the floor is refused" \
    || bad "a dangerously short minimum was accepted"

PW='portal-probe-password-1'
R=$(rpc "$UUID" services/Users create ",\"username\":\"portalprobe\",\"displayName\":\"Portal Probe\",\"email\":\"portalprobe@example.test\",\"password\":\"$PW\"")
PID=$(printf '%s' "$R" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
[ -n "$PID" ] && ok "created a probe account" || bad "could not create the probe" "$(printf '%s' "$R" | head -c 200)"

R=$(rpc "$UUID" services/Roles assign ",\"userId\":$PID,\"role\":\"AUDITOR\"")
printf '%s' "$R" | grep -q '"_Success":true' && ok "gave it a role so it can reach the console" \
                                             || bad "could not assign a role"

PUUID=$(json "$(login_as portalprobe "$PW")" uuid)
[ -n "$PUUID" ] && ok "the probe can sign in" || bad "the probe could not sign in"

sec "A person can see their own account"

R=$(rpc "$PUUID" services/Profile me "")
[ "$(json "$R" username)" = "portalprobe" ] && ok "their own details come back" \
                                            || bad "profile did not return the account" "$(printf '%s' "$R" | head -c 200)"
printf '%s' "$R" | grep -q '"passwordMinLength":14' \
    && ok "and the password rule in force, so the screen can say it up front" \
    || bad "the minimum length is not reported"

sec "Changing your own password"

R=$(rpc "$PUUID" services/Profile changePassword ",\"currentPassword\":\"wrong-one\",\"newPassword\":\"a-brand-new-long-password\"")
[ "$(jbool "$R" ok)" = "false" ] \
    && ok "the current password is required even though the caller is signed in" \
    || bad "an open session was enough to change the password"

R=$(rpc "$PUUID" services/Profile changePassword ",\"currentPassword\":\"$PW\",\"newPassword\":\"short\"")
[ "$(jbool "$R" ok)" = "false" ] && ok "a password below the minimum is refused" \
                                || bad "a short password was accepted"
printf '%s' "$R" | grep -qi "at least 14" && ok "and the message says what is required" \
                                          || bad "the message does not say the minimum"

#  A real entry from the list, and a long one -- the point is that length alone
#  does not rescue a password everybody already tries.  Matching is exact,
#  which is how breach corpora work: "password123456789" is not a known
#  compromised password merely because it starts with one.
R=$(rpc "$PUUID" services/Profile changePassword ",\"currentPassword\":\"$PW\",\"newPassword\":\"correcthorsebatterystaple\"")
[ "$(jbool "$R" ok)" = "false" ] \
    && ok "a long password that is on the breached list is still refused" \
    || bad "a password from every breach list was accepted"

R=$(rpc "$PUUID" services/Profile changePassword ",\"currentPassword\":\"$PW\",\"newPassword\":\"portalprobe-is-my-name\"")
[ "$(jbool "$R" ok)" = "false" ] && ok "a password containing the account name is refused" \
                                || bad "a password containing the username was accepted"

NEW='a-perfectly-ordinary-long-one'
R=$(rpc "$PUUID" services/Profile changePassword ",\"currentPassword\":\"$PW\",\"newPassword\":\"$NEW\"")
[ "$(jbool "$R" ok)" = "true" ] && ok "an ordinary long password is accepted" \
                               || bad "a good password was refused" "$(printf '%s' "$R" | head -c 200)"

[ -n "$(json "$(login_as portalprobe "$NEW")" uuid)" ] \
    && ok "and the new password signs them in" || bad "the new password does not work"
[ -z "$(json "$(login_as portalprobe "$PW")" uuid)" ] \
    && ok "while the old one no longer does" || bad "the old password still works"

sec "A person can see their own sign-in history"

PUUID=$(json "$(login_as portalprobe "$NEW")" uuid)
R=$(rpc "$PUUID" services/Profile loginHistory "")
printf '%s' "$R" | grep -q "Signed in to this console" \
    && ok "their own sign-ins are listed" \
    || bad "no login history" "$(printf '%s' "$R" | head -c 200)"
printf '%s' "$R" | grep -q "Could not sign in" \
    && ok "including the failed attempt, which is the one worth noticing" \
    || bad "failures are not shown"

#  The portal acts only on the caller.  There is no user id parameter anywhere
#  in it, which is what makes it safe for someone with no administrative role.
printf '%s' "$R" | grep -qi '"admin"' \
    && bad "another account's activity leaked into the caller's history" \
    || ok "and nobody else's activity appears in it"

sec "Sessions can be seen and signed out"

#  Two sessions for the same person, so one can be revoked while the other
#  watches it happen.
S1=$(json "$(login_as portalprobe "$NEW")" uuid)
S2=$(json "$(login_as portalprobe "$NEW")" uuid)
[ -n "$S1" ] && [ -n "$S2" ] && [ "$S1" != "$S2" ] \
    && ok "two separate sessions exist" || bad "could not open two sessions"

R=$(rpc "$S1" services/Profile sessions "")
COUNT=$(printf '%s' "$R" | grep -o '"id":' | wc -l)
[ "$COUNT" -ge 2 ] && ok "both are listed ($COUNT)" || bad "sessions were not listed" "$(printf '%s' "$R" | head -c 200)"
printf '%s' "$R" | grep -q '"current":true' \
    && ok "and the one asking is marked, so a person can tell which to keep" \
    || bad "the current session is not identified"

R=$(rpc "$S1" services/Profile revokeSession ",\"id\":\"$S2\"")
[ "$(jbool "$R" ok)" = "true" ] && ok "one session signs another out" || bad "could not revoke"

#  The property that makes the button mean anything.  Leaning on the framework's
#  periodic re-validation would leave the revoked session working for up to a
#  couple of minutes -- and the reason somebody presses this is that they think
#  another person is using it.
R=$(rpc "$S2" services/Profile me "")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "the revoked session is refused on its very next request, not eventually" \
    || bad "a revoked session still worked" "$(printf '%s' "$R" | head -c 200)"

R=$(rpc "$S1" services/Profile me "")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "while the session that did the revoking carries on" \
    || bad "revoking one session broke the other"

#  Revoking somebody else's session would be a denial of service dressed as a
#  security feature.
AUUID=$(json "$(login_as "$ADMIN" "$ADMIN_PW")" uuid)
R=$(rpc "$S1" services/Profile revokeSession ",\"id\":\"$AUUID\"")
[ "$(jbool "$R" ok)" = "false" ] \
    && ok "and nobody can sign out a session that is not theirs" \
    || bad "one account revoked another account's session"

sec "Clean up"
R=$(rpc "$UUID" services/Users delete ",\"userId\":$PID")
printf '%s' "$R" | grep -q '"_Success":true' && ok "probe removed" || bad "could not remove the probe"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
