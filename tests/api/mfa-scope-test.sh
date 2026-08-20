#!/usr/bin/env bash
#
# Who a second factor is required of -- and the door that never asked.
#
# Version 2 plan section 4 gives the administrator four choices:
#
#     Require MFA for:
#         [ ] Everyone
#         [x] Administrators
#         [ ] Remote application login
#         [ ] Selected groups
#
# Only the first two were built.  This suite covers the other two, and the
# security hole that building them uncovered.
#
# THE HOLE.  The single sign-on endpoint enforced no second factor whatsoever.
# An account with an authenticator enrolled -- one whose owner believes it is
# protected, and which the console refuses to admit on a password alone
# precisely so that no door is weaker than another -- could be signed in there
# with the password by itself and handed a token for an application.
#
# That is worse than it sounds for two reasons.  The console is reached from the
# office; the single sign-on form is reachable by anyone who knows a client id,
# which in many deployments means the open internet.  And the bypass was silent:
# the person's authenticator kept working at the console, so nothing about their
# experience suggested the factor could be skipped elsewhere.
#
# The first section fires that bypass with a real enrolled account and a real
# TOTP code, and requires that a password alone no longer gets a code.
#
# Usage:  TUX_ADMIN_PW=... tests/api/mfa-scope-test.sh [base-url]
#
set -uo pipefail

BASE="${1:-http://localhost:8001}"
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"
PW='ZzMfaScope!9137xK'

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
rpc()  { curl -sk --max-time 60 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
              -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"; }
login(){ curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
              -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$1\",\"password\":\"$2\"}"; }

#  A real TOTP code from a real secret.  Anything less would not distinguish
#  "the factor is checked" from "the factor is accepted".
#  Waits for the next 30-second window before generating.  A TOTP code is
#  single-use -- the server records when a credential was last used and refuses
#  the same window twice, which is correct, and is exactly what replay
#  protection means.  A test that generates two codes in quick succession is
#  therefore testing its own impatience; this cost two false failures before it
#  was written down.
fresh_totp() {
    python3 -c "import time; time.sleep(30 - (time.time() % 30) + 1)"
    totp "$1"
}

totp() { python3 - "$1" <<'PY'
import base64, hmac, hashlib, struct, sys, time
key = base64.b32decode(sys.argv[1] + '=' * (-len(sys.argv[1]) % 8), casefold=True)
c = int(time.time()) // 30
h = hmac.new(key, struct.pack('>Q', c), hashlib.sha1).digest()
o = h[19] & 15
print('%06d' % ((struct.unpack('>I', h[o:o+4])[0] & 0x7fffffff) % 1000000))
PY
}

echo "======================================================================"
echo "  Who a second factor is required of  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(login "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

#  Leftovers from an interrupted run.
for U in $(rpc "$UUID" services/Users list ',"search":"zzmfa"' | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for u in d.get('users',[]):
    if u.get('username','').startswith('zzmfa'): print(u['userId'])"); do
    rpc "$UUID" services/Users delete ",\"userId\":$U" >/dev/null 2>&1
done
for G in $(rpc "$UUID" services/Groups list ',"search":"zzmfa"' | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for g in d.get('groups',[]):
    if g.get('name','').startswith('zzmfa'): print(g['groupId'])"); do
    rpc "$UUID" services/Mfa setRequiredGroup ",\"groupId\":$G,\"required\":false" >/dev/null 2>&1
    rpc "$UUID" services/Groups delete ",\"groupId\":$G" >/dev/null 2>&1
done

R=$(rpc "$UUID" services/Users create ",\"username\":\"zzmfauser\",\"displayName\":\"Zz Mfa\",\"password\":\"$PW\"")
UID1=$(printf '%s' "$R" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
[ -n "$UID1" ] && ok "an ordinary employee exists" || { bad "could not create the probe" "$R"; exit 1; }

R=$(rpc "$UUID" services/Groups create ',"name":"zzmfagrp","description":"probe"')
GID=$(printf '%s' "$R" | sed -n 's/.*"groupId":\([0-9]*\).*/\1/p')
[ -n "$GID" ] && ok "and a group to put them in" || { bad "could not create the group" "$R"; exit 1; }

cleanup() {
    rpc "$UUID" services/Mfa setRequiredGroup ",\"groupId\":$GID,\"required\":false" >/dev/null 2>&1
    rpc "$UUID" services/Settings update ",\"key\":\"mfa_require_sso\",\"value\":\"false\"" >/dev/null 2>&1
    rpc "$UUID" services/Users delete ",\"userId\":$UID1" >/dev/null 2>&1
    rpc "$UUID" services/Groups delete ",\"groupId\":$GID" >/dev/null 2>&1
    [ -n "${APPID:-}" ] && rpc "$UUID" services/Applications remove ",\"applicationId\":$APPID" >/dev/null 2>&1
}
trap cleanup EXIT

sec "Selected groups (section 4, fourth choice)"

S=$(rpc "$UUID" services/Mfa status "")
printf '%s' "$S" | grep -q '"required"' \
    && ok "the server answers whether a factor is required, rather than only naming the setting" \
    || bad "Mfa.status does not report a per-person answer" "$(printf '%s' "$S" | head -c 200)"

EUUID=$(json "$(login zzmfauser "$PW")" uuid)
[ -n "$EUUID" ] && ok "the employee can sign in with a password alone to begin with" \
                || bad "the employee could not sign in"
R=$(rpc "$EUUID" services/Mfa status "")
printf '%s' "$R" | grep -q '"required":false' \
    && ok "and is told no second factor is required of them" \
    || bad "a factor is required before any policy was set" "$(printf '%s' "$R" | head -c 200)"

rpc "$UUID" services/Groups setMembership ",\"groupId\":$GID,\"userId\":$UID1,\"member\":true" >/dev/null
R=$(rpc "$UUID" services/Mfa setRequiredGroup ",\"groupId\":$GID,\"required\":true")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "an administrator can require a factor of one group" \
    || bad "could not mark the group" "$(printf '%s' "$R" | head -c 200)"

R=$(rpc "$UUID" services/Mfa requiredGroups "")
printf '%s' "$R" | grep -q 'zzmfagrp' \
    && ok "and the list of such groups can be read back" || bad "the group is not listed" "$R"

R=$(rpc "$EUUID" services/Mfa status "")
if printf '%s' "$R" | grep -q '"required":true'; then
    ok "the member is now told a factor IS required of them"
else
    bad "a member of a required group is still told it is optional" "$(printf '%s' "$R" | head -c 200)"
fi
printf '%s' "$R" | grep -q '"requiredByGroup":true' \
    && ok "and told it is because of their group, not a blanket rule" \
    || bad "the reason is not reported"

#  Somebody NOT in the group must be unaffected -- otherwise "selected groups"
#  is just "everyone" with extra steps.
R=$(rpc "$UUID" services/Groups setMembership ",\"groupId\":$GID,\"userId\":$UID1,\"member\":false")
R=$(rpc "$EUUID" services/Mfa status "")
printf '%s' "$R" | grep -q '"required":false' \
    && ok "and removing them from the group lifts it again" \
    || bad "leaving the group did not lift the requirement" "$(printf '%s' "$R" | head -c 200)"
rpc "$UUID" services/Groups setMembership ",\"groupId\":$GID,\"userId\":$UID1,\"member\":true" >/dev/null

R=$(rpc "$EUUID" services/Mfa setRequiredGroup ",\"groupId\":$GID,\"required\":false")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "an ordinary employee cannot change who a factor is required of" \
    || bad "an employee changed the MFA policy" "$(printf '%s' "$R" | head -c 200)"

sec "Remote application login (section 4, third choice)"

#  Clear the group policy set above.  Leaving it on would mean the "no policy"
#  case below is not the no-policy case at all -- the first version of this
#  suite did exactly that, and reported the product broken for obeying the
#  requirement the suite had just set.
rpc "$UUID" services/Mfa setRequiredGroup ",\"groupId\":$GID,\"required\":false" >/dev/null

REDIRECT="https://mfascope.example.test/cb"
R=$(rpc "$UUID" services/Applications create ",\"name\":\"ZzMfa Probe\",\"redirectUris\":\"$REDIRECT\"")
APPID=$(printf '%s' "$R" | sed -n 's/.*"applicationId":\([0-9]*\).*/\1/p')
CLIENT_ID=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('clientId',''))")
[ -n "$CLIENT_ID" ] && ok "an application is registered" || { bad "could not register" "$R"; exit 1; }
rpc "$UUID" services/Applications grant ",\"applicationId\":$APPID,\"targetType\":\"ALL_USERS\"" >/dev/null

VER="zzmfascopeverifier1234567890abcdefghijklmnop"
CHAL=$(python3 -c "
import hashlib,base64,sys
print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$VER")
ARGS=(--data-urlencode "client_id=$CLIENT_ID" --data-urlencode "redirect_uri=$REDIRECT"
      --data-urlencode "response_type=code" --data-urlencode "scope=openid"
      --data-urlencode "code_challenge=$CHAL" --data-urlencode "code_challenge_method=S256")

#  The real browser flow: fetch the form, post it back with the token.
sso() {   # sso <user> <pw> [extra curl args...] -> headers + body of the POST
    local jar form csrf
    jar=$(mktemp)
    form=$(curl -sk --max-time 30 -c "$jar" -G "$BASE/oidc/authorize" "${ARGS[@]}" 2>/dev/null)
    csrf=$(printf '%s' "$form" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
    SSO_JAR="$jar"
    curl -sk --max-time 30 -b "$jar" -D - -X POST "$BASE/oidc/authorize" "${ARGS[@]}" \
         --data-urlencode "csrf=$csrf" \
         --data-urlencode "username=$1" --data-urlencode "password=$2" "${@:3}" 2>/dev/null
}
issued() { printf '%s' "$1" | grep -qi "^location:.*[?&]code="; }

R=$(sso zzmfauser "$PW")
issued "$R" && ok "with no policy and no enrollment, a password alone signs in" \
             || bad "the ordinary flow broke" "$(printf '%s' "$R" | head -c 200)"

#  Now enrol a real authenticator for this person.
E=$(rpc "$EUUID" services/Mfa begin "")
SECRET=$(printf '%s' "$E" | sed -n 's/.*[?&]secret=\([A-Z2-7]*\).*/\1/p')
[ -n "$SECRET" ] && ok "the employee enrolled an authenticator" || bad "no secret returned" "$E"
C=$(fresh_totp "$SECRET")
R=$(rpc "$EUUID" services/Mfa confirm ",\"code\":\"$C\"")
printf '%s' "$R" | grep -q '"ok":true' && ok "and confirmed it with a real code" \
                                       || bad "could not confirm" "$(printf '%s' "$R" | head -c 200)"

#  THE BYPASS.  Before the fix this returned a code.
R=$(sso zzmfauser "$PW")
if issued "$R"; then
    bad "an enrolled account was signed in to an application with the password alone" \
        "this is the bypass: the console refuses this, single sign-on did not"
else
    ok "an enrolled account is NOT signed in to an application by password alone"
fi
printf '%s' "$R" | grep -qi "authenticator" \
    && ok "and the form asks for the code from their authenticator" \
    || bad "the second stage was not offered" "$(printf '%s' "$R" | head -c 300)"

#  And the whole flow, finished properly with a real code.
JAR=$(mktemp)
FORM=$(curl -sk --max-time 30 -c "$JAR" -G "$BASE/oidc/authorize" "${ARGS[@]}" 2>/dev/null)
CSRF=$(printf '%s' "$FORM" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
STAGE1=$(curl -sk --max-time 30 -b "$JAR" -c "$JAR" -X POST "$BASE/oidc/authorize" "${ARGS[@]}" \
         --data-urlencode "csrf=$CSRF" \
         --data-urlencode "username=zzmfauser" --data-urlencode "password=$PW" 2>/dev/null)
TOKEN=$(printf '%s' "$STAGE1" | sed -n 's/.*name="mfa_challenge" value="\([^"]*\)".*/\1/p' | head -1)
CSRF2=$(printf '%s' "$STAGE1" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
[ -n "$TOKEN" ] && ok "the second stage carries a challenge token" || bad "no challenge token in the form"
printf '%s' "$STAGE1" | grep -q 'name="password"' \
    && bad "the second-stage form still contains a password field" \
    || ok "and does not put the password back in the page"

C2=$(fresh_totp "$SECRET")
R=$(curl -sk --max-time 30 -b "$JAR" -D - -o /dev/null -X POST "$BASE/oidc/authorize" "${ARGS[@]}" \
    --data-urlencode "csrf=$CSRF2" --data-urlencode "mfa_challenge=$TOKEN" \
    --data-urlencode "mfa_code=$C2" 2>/dev/null)
issued "$R" && ok "a correct code completes the sign-in and issues a code" \
             || bad "the second factor did not complete the sign-in" "$(printf '%s' "$R" | head -c 250)"

#  A wrong code must not.
JAR2=$(mktemp)
FORM=$(curl -sk --max-time 30 -c "$JAR2" -G "$BASE/oidc/authorize" "${ARGS[@]}" 2>/dev/null)
CSRF=$(printf '%s' "$FORM" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
STAGE1=$(curl -sk --max-time 30 -b "$JAR2" -c "$JAR2" -X POST "$BASE/oidc/authorize" "${ARGS[@]}" \
         --data-urlencode "csrf=$CSRF" \
         --data-urlencode "username=zzmfauser" --data-urlencode "password=$PW" 2>/dev/null)
TOKEN=$(printf '%s' "$STAGE1" | sed -n 's/.*name="mfa_challenge" value="\([^"]*\)".*/\1/p' | head -1)
CSRF2=$(printf '%s' "$STAGE1" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
R=$(curl -sk --max-time 30 -b "$JAR2" -D - -o /dev/null -X POST "$BASE/oidc/authorize" "${ARGS[@]}" \
    --data-urlencode "csrf=$CSRF2" --data-urlencode "mfa_challenge=$TOKEN" \
    --data-urlencode "mfa_code=000000" 2>/dev/null)
issued "$R" && bad "a wrong code still issued an authorization code" \
             || ok "a wrong code does not"

#  The policy switch itself: required for applications, for somebody with no
#  authenticator at all.
R=$(rpc "$UUID" services/Users create ",\"username\":\"zzmfabare\",\"displayName\":\"Zz Bare\",\"password\":\"$PW\"")
BARE=$(printf '%s' "$R" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
R=$(sso zzmfabare "$PW")
issued "$R" && ok "somebody with no authenticator signs in while the switch is off" \
             || bad "the unenrolled flow broke" "$(printf '%s' "$R" | head -c 200)"

R=$(rpc "$UUID" services/Settings update ',"key":"mfa_require_sso","value":"true"')
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "an administrator can require a factor for application sign-in" \
    || bad "could not set mfa_require_sso" "$(printf '%s' "$R" | head -c 200)"

R=$(sso zzmfabare "$PW")
if issued "$R"; then
    bad "the switch is on and an unenrolled account still got a code"
else
    ok "and then an account with no authenticator is refused"
fi
printf '%s' "$R" | grep -qi "portal" \
    && ok "and told where to set one up" || bad "the refusal does not say what to do"

rpc "$UUID" services/Users delete ",\"userId\":$BARE" >/dev/null 2>&1
rpc "$UUID" services/Settings update ',"key":"mfa_require_sso","value":"false"' >/dev/null

sec "The console still behaves"

R=$(login zzmfauser "$PW")
printf '%s' "$R" | grep -q '"mfaRequired":true' \
    && ok "the console still asks an enrolled user for their second factor" \
    || bad "the console no longer asks for a factor" "$(printf '%s' "$R" | head -c 200)"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
