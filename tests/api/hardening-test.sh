#!/usr/bin/env bash
#
# The security holes found in the Version 2 review, and their fixes.
#
# Each check here corresponds to something that was actually wrong and was
# measured to be wrong before it was fixed -- not to a property somebody hoped
# was true.  They are kept as tests because every one of them was invisible from
# reading the code: the rate limiter existed and was simply never called, and the
# token storage looked correct until somebody read the table.
#
#   1. Password guessing was unlimited.  Twelve guesses a second against the
#      administrator account, no delay, no lockout.
#   2. Authorization codes and access tokens were stored in plain text, so
#      anyone who could read the database could complete somebody's sign-in.
#   3. Nothing deleted expired codes or tokens.
#   4. The single sign-on form and the public API had no limit either.
#
# Usage:  tests/api/hardening-test.sh [base-url]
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

rpc() {
    curl -sk --max-time 60 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"
}
attempt() {   # attempt <username> <password> -> retryAfterSeconds (0 when evaluated)
    curl -sk --max-time 20 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
      -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$1\",\"password\":\"$2\"}" \
      | python3 -c "import json,sys
try: print(json.load(sys.stdin).get('retryAfterSeconds',0))
except Exception: print(0)"
}

echo "======================================================================"
echo "  Security hardening  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
      -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

sec "Password guessing is bounded (was: unlimited)"

#  A username nobody uses, so this test never slows a real account down.
PROBE="zz-bruteforce-probe-$$"
BLOCKED=0
for i in $(seq 1 10); do
    W=$(attempt "$PROBE" "wrong-$i")
    [ "$W" != "0" ] && BLOCKED=$((BLOCKED+1))
done
[ "$BLOCKED" -gt 0 ] \
    && ok "repeated wrong passwords start being refused ($BLOCKED of 10 refused outright)" \
    || bad "ten wrong passwords in a row were all evaluated -- guessing is unlimited"

#  The refusal must say how long, so an honest client can wait rather than spin.
W=$(attempt "$PROBE" "wrong-again")
[ "$W" != "0" ] \
    && ok "and the refusal says how long to wait (${W}s)" \
    || bad "a refusal carries no retry time"

#  THE property that makes this a protection rather than a nuisance: guessing at
#  one account must not lock out another.  A limiter keyed only by username is a
#  way to lock any administrator out on purpose.
OTHER=$(attempt "zz-different-account-$$" "whatever")
[ "$OTHER" = "0" ] \
    && ok "and a different account is unaffected -- no collateral lockout" \
    || bad "guessing at one account slowed down another" "waited ${OTHER}s"

#  And a correct password still works, immediately, for an account that was not
#  the one being guessed at.
UUID2=$(json "$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
       -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}")" uuid)
[ -n "$UUID2" ] \
    && ok "and the real administrator can still sign in while an attack is running" \
    || bad "the administrator was locked out by somebody else's guessing"

sec "Measured: how many passwords can actually be checked"

CHECKED=$(python3 - "$BASE" "$PROBE" <<'PY'
import json, sys, time, urllib.request
base, probe = sys.argv[1], sys.argv[2] + '-rate'
evaluated = 0
end = time.time() + 12
while time.time() < end:
    body = json.dumps({"_class": "services/Mfa", "_method": "beginLogin",
                       "username": probe, "password": "x"}).encode()
    req = urllib.request.Request(base + '/rest', body, {'Content-Type': 'application/json'})
    try:
        d = json.loads(urllib.request.urlopen(req, timeout=10).read())
    except Exception:
        continue
    if not d.get('retryAfterSeconds'):
        evaluated += 1
    time.sleep(0.05)
print(evaluated)
PY
)
#  Before the fix this was every request that fit in the window -- hundreds.
[ "$CHECKED" -le 12 ] \
    && ok "only $CHECKED passwords were actually checked in 12 seconds of continuous guessing" \
    || bad "$CHECKED passwords were checked in 12 seconds; the limit is not working"

sec "Nothing usable is stored: codes and tokens are hashed"

R=$(rpc "$UUID" services/Applications create ",\"name\":\"ZzHardening $$\",\"redirectUris\":\"https://app.example.test/cb\"")
AID=$(printf '%s' "$R" | sed -n 's/.*"applicationId":\([0-9]*\).*/\1/p')
CID=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('clientId',''))")
CSEC=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('clientSecret',''))")
[ -n "$AID" ] && ok "registered a probe application" || { bad "could not register" "$R"; exit 1; }
rpc "$UUID" services/Applications grant ",\"applicationId\":$AID,\"targetType\":\"ALL_USERS\"" >/dev/null

VER="zzhardeningverifier1234567890abcdefghijklmnop"
CHAL=$(python3 -c "
import hashlib,base64,sys
print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$VER")
#  Fetch the login form, then post it back with the token it carries -- the
#  endpoint refuses a bare POST of credentials, which is the login-CSRF shape
#  (see tests/api/sso-csrf-test.sh).
AUTH_ARGS=(--data-urlencode "client_id=$CID" --data-urlencode "redirect_uri=https://app.example.test/cb"
           --data-urlencode "response_type=code" --data-urlencode "scope=openid"
           --data-urlencode "code_challenge=$CHAL" --data-urlencode "code_challenge_method=S256")
JAR=$(mktemp)
FORM=$(curl -sk --max-time 30 -c "$JAR" -G "$BASE/oidc/authorize" "${AUTH_ARGS[@]}" 2>/dev/null)
CSRF=$(printf '%s' "$FORM" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
LOC=$(curl -sk --max-time 30 -b "$JAR" -o /dev/null -D - -X POST "$BASE/oidc/authorize" \
      "${AUTH_ARGS[@]}" --data-urlencode "csrf=$CSRF" \
      --data-urlencode "username=$ADMIN" --data-urlencode "password=$ADMIN_PW" \
      | sed -n 's/^[Ll]ocation: *//p' | tr -d '\r')
rm -f "$JAR"
CODE=$(printf '%s' "$LOC" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
[ -n "$CODE" ] && ok "obtained an authorization code" || bad "no code issued" "$LOC"

#  The code the browser carries must not appear anywhere in the database.
if [ -n "${TUX_DB_CHECK:-}" ] && [ -n "$CODE" ]; then
    N=$(PGPASSWORD="$TUX_DB_PW" psql -h "${TUX_DB_HOST:-localhost}" -U "${TUX_DB_USER:-tuxdom}" \
        -d "${TUX_DB_NAME:-tuxdom}" -tAc "select count(*) from oidc_code where code = '$CODE'" 2>/dev/null)
    [ "$N" = "0" ] \
        && ok "and the code itself is NOT in the database (only its hash)" \
        || bad "the raw authorization code is stored and could be replayed by anyone reading the table"
else
    echo "        (set TUX_DB_CHECK=1 with database credentials to assert storage directly)"
fi

TOK=$(curl -sk --max-time 30 -X POST "$BASE/oidc/token" \
      --data-urlencode "grant_type=authorization_code" --data-urlencode "code=$CODE" \
      --data-urlencode "redirect_uri=https://app.example.test/cb" \
      --data-urlencode "code_verifier=$VER" \
      --data-urlencode "client_id=$CID" --data-urlencode "client_secret=$CSEC")
ACCESS=$(printf '%s' "$TOK" | python3 -c "import json,sys; print(json.load(sys.stdin).get('access_token',''))")
[ -n "$ACCESS" ] && ok "exchanged it for a token, so hashing did not break the flow" \
                 || bad "the token exchange failed after hashing" "$(printf '%s' "$TOK" | head -c 160)"

R=$(curl -sk --max-time 20 -H "Authorization: Bearer $ACCESS" "$BASE/oidc/userinfo")
printf '%s' "$R" | grep -q '"sub"' \
    && ok "and the access token still works at userinfo" || bad "userinfo broke" "$R"

sec "A client secret cannot be guessed freely"

REFUSED=0
for i in $(seq 1 8); do
    S=$(curl -sk --max-time 20 -o /dev/null -w '%{http_code}' -X POST "$BASE/oidc/token" \
        --data-urlencode "grant_type=authorization_code" --data-urlencode "code=irrelevant" \
        --data-urlencode "redirect_uri=https://app.example.test/cb" \
        --data-urlencode "client_id=$CID" --data-urlencode "client_secret=guess-$i")
    [ "$S" = "429" ] && REFUSED=$((REFUSED+1))
done
[ "$REFUSED" -gt 0 ] \
    && ok "repeated wrong client secrets are refused ($REFUSED of 8 with HTTP 429)" \
    || bad "a client secret can be guessed as fast as requests can be sent"

sec "An API bearer token cannot be guessed freely"

REFUSED=0
for i in $(seq 1 8); do
    S=$(curl -sk --max-time 20 -o /dev/null -w '%{http_code}' \
        -H "Authorization: Bearer tux_notarealtoken$i" "$BASE/api/public/whoami")
    [ "$S" = "429" ] && REFUSED=$((REFUSED+1))
done
[ "$REFUSED" -gt 0 ] \
    && ok "repeated bad tokens are refused ($REFUSED of 8 with HTTP 429)" \
    || bad "API tokens can be guessed as fast as requests can be sent"

sec "A session dies with the account (was: it did not)"

#  This is the one that matters most in an ordinary organization: somebody
#  leaves, an administrator disables their account, and everybody believes the
#  matter is closed.  Until this was fixed, their console session went on
#  working -- against every service, with full administrator rights -- until the
#  server happened to restart.  Measured, not assumed.
R=$(rpc "$UUID" services/Users create ",\"username\":\"zzsessionprobe$$\",\"displayName\":\"Session Probe\",\"password\":\"Correct-Horse-9\",\"isAdmin\":true")
PROBE_ID=$(rpc "$UUID" services/Users list "" | python3 -c "
import json,sys
for u in json.load(sys.stdin).get('users',[]):
    if u.get('username')=='zzsessionprobe$$': print(u.get('userId'))")
PROBE_SESSION=$(json "$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
    -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"zzsessionprobe$$\",\"password\":\"Correct-Horse-9\"}")" uuid)

if [ -n "$PROBE_ID" ] && [ -n "$PROBE_SESSION" ]; then
    R=$(rpc "$PROBE_SESSION" services/Dashboard summary "")
    printf '%s' "$R" | grep -q '"_Success":true' \
        && ok "a new administrator's session works" || bad "the probe session never worked"

    rpc "$UUID" services/Users setEnabled ",\"userId\":$PROBE_ID,\"enabled\":false" >/dev/null
    R=$(rpc "$PROBE_SESSION" services/Dashboard summary "")
    printf '%s' "$R" | grep -q '"_Success":true' \
        && bad "DISABLING the account left its session working -- a dismissed administrator keeps control" \
        || ok "and disabling the account stops that session immediately"

    rpc "$UUID" services/Users setEnabled ",\"userId\":$PROBE_ID,\"enabled\":true" >/dev/null
    rpc "$UUID" services/Users update ",\"userId\":$PROBE_ID,\"isAdmin\":false" >/dev/null
    rpc "$UUID" services/Users delete ",\"userId\":$PROBE_ID" >/dev/null
    R=$(rpc "$PROBE_SESSION" services/Dashboard summary "")
    printf '%s' "$R" | grep -q '"_Success":true' \
        && bad "DELETING the account left its session working" \
        || ok "and deleting the account stops it too"
else
    bad "could not create a probe account to test session invalidation"
fi

sec "Clean up"
rpc "$UUID" services/Applications remove ",\"applicationId\":$AID" >/dev/null
ok "probe application removed"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
