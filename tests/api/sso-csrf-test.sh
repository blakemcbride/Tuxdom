#!/usr/bin/env bash
#
# Login CSRF against the single sign-on authorization endpoint.
#
# This suite fires the attacks rather than inspecting the fix.  Each one is a
# request an attacker can actually cause a victim's browser to make, and the
# test asserts that no authorization code comes back.
#
# WHY THIS ATTACK IS WORTH ITS OWN SUITE.  Login CSRF runs backwards to the
# theft everyone pictures.  The attacker does not take over the victim's
# account; they push the victim INTO the attacker's account and leave them
# there.  The browser shows the real application at the real address, logged in,
# working normally -- and every invoice the victim uploads, every number they
# type, every file they save goes into an account the attacker opens later at
# their convenience.  Nothing looks wrong at any point, which is why it survives
# in products for years.
#
# THE THREE SHAPES, in the order they were possible here:
#
#   1. GET with credentials in the query string.  getParameter merges the query
#      string with the form body, so the endpoint could not tell a form
#      submission from a URL.  <img src="https://sso/oidc/authorize?...
#      &username=attacker&password=..."> in an email or a forum post was a
#      complete, silent sign-in.  No JavaScript, no form, no POST.
#
#   2. Cross-site POST.  An attacker's page auto-submits a form to the endpoint.
#      Refused now because the request carries no token this server issued.
#
#   3. POST with a guessed token.  Refused because the value is compared against
#      the cookie, which an attacker's page cannot read.
#
# And the flow a real browser performs must still work, or the fix is just an
# outage: the last section signs in properly and requires a code.
#
# Usage:  tests/api/sso-csrf-test.sh [console-base-url] [issuer-base-url]
#
set -uo pipefail

BASE="${1:-http://localhost:8001}"
ISS="${2:-$BASE}"
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
rpc() {
    curl -sk --max-time 60 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$UUID\",\"_class\":\"$1\",\"_method\":\"$2\"$3}"
}
#  A Location header means a code was issued, which means the attack worked.
issued() { printf '%s' "$1" | grep -qi "^location:.*[?&]code="; }

echo "======================================================================"
echo "  Login CSRF at the single sign-on endpoint  ($ISS)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

REDIRECT="https://csrf.example.test/callback"
VERIFIER="zzcsrfverifier1234567890abcdefghijklmnopqrstuvwxy"
CHALLENGE=$(python3 -c "
import hashlib,base64,sys
print(base64.urlsafe_b64encode(hashlib.sha256(sys.argv[1].encode()).digest()).rstrip(b'=').decode())" "$VERIFIER")

#  Leftovers from an interrupted run.
OLD=$(rpc services/Applications list "" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for a in d.get('applications',[]):
    if a['name'].startswith('ZzCsrf'): print(a['applicationId'])")
for I in $OLD; do rpc services/Applications remove ",\"applicationId\":$I" >/dev/null 2>&1; done

R=$(rpc services/Applications create ",\"name\":\"ZzCsrf Probe\",\"redirectUris\":\"$REDIRECT\"")
APPID=$(printf '%s' "$R" | sed -n 's/.*"applicationId":\([0-9]*\).*/\1/p')
CLIENT_ID=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('clientId',''))")
[ -n "$CLIENT_ID" ] || { bad "could not register the probe application" "$R"; exit 1; }
rpc services/Applications grant ",\"applicationId\":$APPID,\"targetType\":\"ALL_USERS\"" >/dev/null
ok "a probe application exists, and everyone is granted access to it"

cleanup() { rpc services/Applications remove ",\"applicationId\":$APPID" >/dev/null 2>&1; }
trap cleanup EXIT

COMMON=(--data-urlencode "client_id=$CLIENT_ID"
        --data-urlencode "redirect_uri=$REDIRECT"
        --data-urlencode "response_type=code"
        --data-urlencode "scope=openid profile groups"
        --data-urlencode "state=csrf-probe"
        --data-urlencode "code_challenge=$CHALLENGE"
        --data-urlencode "code_challenge_method=S256")

sec "Attack 1: credentials in a GET, the way an <img> tag would send them"

#  Correct credentials on purpose.  A test that used wrong ones would pass
#  whether or not the hole was fixed, which is the failure mode that lets a
#  vulnerability sit behind a green suite.
#  Headers AND body: whether a code was issued is a header question, whether
#  the form came back instead is a body one.
BODY=$(mktemp)
R=$(curl -sk --max-time 30 -o "$BODY" -D - -G "$ISS/oidc/authorize" "${COMMON[@]}" \
    --data-urlencode "username=$ADMIN" --data-urlencode "password=$ADMIN_PW" 2>/dev/null)
if issued "$R"; then
    bad "a GET carrying valid credentials completed a sign-in" \
        "an <img src> or a link is enough to log a victim in as the attacker"
else
    ok "a GET carrying valid credentials issues no code"
fi
grep -qi "sign in to" "$BODY" \
    && ok "and the login form is shown instead, as for any visitor" \
    || bad "the response was neither a code nor the login form" "$(head -c 120 "$BODY")"
rm -f "$BODY"

sec "Attack 2: a cross-site POST, the way an auto-submitting form would send it"

R=$(curl -sk --max-time 30 -o /dev/null -D - -X POST "$ISS/oidc/authorize" "${COMMON[@]}" \
    --data-urlencode "username=$ADMIN" --data-urlencode "password=$ADMIN_PW" 2>/dev/null)
issued "$R" \
    && bad "a POST with no form token completed a sign-in" \
    || ok "a POST with no form token issues no code"

sec "Attack 3: a POST with a guessed token"

#  The attacker knows the field is called csrf and puts something in it.  The
#  value is compared against the cookie, which their page cannot read.
JAR=$(mktemp)
curl -sk --max-time 30 -c "$JAR" -o /dev/null -G "$ISS/oidc/authorize" "${COMMON[@]}" 2>/dev/null
R=$(curl -sk --max-time 30 -b "$JAR" -o /dev/null -D - -X POST "$ISS/oidc/authorize" "${COMMON[@]}" \
    --data-urlencode "csrf=guessed-value" \
    --data-urlencode "username=$ADMIN" --data-urlencode "password=$ADMIN_PW" 2>/dev/null)
issued "$R" \
    && bad "a POST with a wrong token completed a sign-in" \
    || ok "a POST whose token does not match the cookie issues no code"

#  And the mirror image: the right field, no cookie.  This is what SameSite
#  produces in a real browser -- the cookie is simply not sent cross-site.
FORM=$(curl -sk --max-time 30 -c "$JAR" -G "$ISS/oidc/authorize" "${COMMON[@]}" 2>/dev/null)
CSRF=$(printf '%s' "$FORM" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
[ -n "$CSRF" ] && ok "the login form carries a token" || bad "the form has no token field"
R=$(curl -sk --max-time 30 -o /dev/null -D - -X POST "$ISS/oidc/authorize" "${COMMON[@]}" \
    --data-urlencode "csrf=$CSRF" \
    --data-urlencode "username=$ADMIN" --data-urlencode "password=$ADMIN_PW" 2>/dev/null)
issued "$R" \
    && bad "a POST with the token but no cookie completed a sign-in" \
    || ok "a POST with the token but no cookie issues no code"

sec "The cookie itself"

HDRS=$(curl -sk --max-time 30 -o /dev/null -D - -G "$ISS/oidc/authorize" "${COMMON[@]}" 2>/dev/null)
SC=$(printf '%s' "$HDRS" | grep -i "^set-cookie:.*tux_oidc_csrf" | head -1)
[ -n "$SC" ] && ok "serving the form sets the token cookie" || bad "no token cookie was set"
printf '%s' "$SC" | grep -qi "httponly" \
    && ok "it is HttpOnly, so no script on any page can read it" \
    || bad "the token cookie is readable by script"
printf '%s' "$SC" | grep -qi "samesite=strict" \
    && ok "and SameSite=Strict, so it is not sent cross-site at all" \
    || bad "the token cookie is not SameSite=Strict"
case "$ISS" in
    https://*) printf '%s' "$SC" | grep -qi "secure" \
                   && ok "and Secure, because this issuer is https" \
                   || bad "the token cookie is not marked Secure over https" ;;
    *)         ok "Secure is not asserted over plain http (it would be dropped)" ;;
esac

sec "The real flow still works"

#  Everything above is worthless if it also broke signing in.
JAR2=$(mktemp)
FORM=$(curl -sk --max-time 30 -c "$JAR2" -G "$ISS/oidc/authorize" "${COMMON[@]}" 2>/dev/null)
CSRF=$(printf '%s' "$FORM" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
R=$(curl -sk --max-time 30 -b "$JAR2" -o /dev/null -D - -X POST "$ISS/oidc/authorize" "${COMMON[@]}" \
    --data-urlencode "csrf=$CSRF" \
    --data-urlencode "username=$ADMIN" --data-urlencode "password=$ADMIN_PW" 2>/dev/null)
if issued "$R"; then
    ok "a browser that fetched the form and posted it back is issued a code"
else
    bad "the legitimate two-step sign-in no longer works" \
        "$(printf '%s' "$R" | head -3 | tr '\n' ' ')"
fi

#  The hidden fields must survive the round trip, or the application gets a
#  redirect it cannot correlate.
printf '%s' "$R" | grep -qi "^location:.*state=csrf-probe" \
    && ok "and the state comes back unchanged" || bad "state was lost"

sec "The refusal is visible afterwards"

#  A rejected forgery that nobody can see is a rejected forgery nobody learns
#  from.  This is how an administrator finds out they are being targeted.
A=$(rpc services/Audit search ",\"search\":\"form token\",\"limit\":20")
printf '%s' "$A" | grep -qi "form token" \
    && ok "the rejected sign-in is recorded in the audit log" \
    || bad "nothing was written to the audit log about the rejected attempts"

rm -f "$JAR" "$JAR2"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
