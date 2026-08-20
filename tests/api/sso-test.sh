#!/usr/bin/env bash
#
# OpenID Connect single sign-on.
#
# Version 2 plan sections 6, 7, 7.1, and phase 3.  The exit criterion is that "a
# modern internal web application can delegate login completely to the central
# server", so this test behaves like one: it discovers the endpoints, runs the
# authorization code flow with PKCE, exchanges the code, and VERIFIES THE
# ID_TOKEN SIGNATURE against the published JWKS -- which is the step a real
# client library performs and the one that fails if anything about the key,
# the encoding, or the signing is subtly wrong.
#
# The refusals matter as much as the flow: an unregistered redirect address, a
# missing or wrong PKCE verifier, a replayed code, and a user without access
# must all be turned away.
#
# Usage:  tests/api/sso-test.sh [console-base-url] [issuer-base-url]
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

login_as() {
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$1\",\"password\":\"$2\"}"
}
rpc() {
    curl -sk --max-time 60 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"
}

echo "======================================================================"
echo "  OpenID Connect single sign-on  ($ISS)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(login_as "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

REDIRECT="https://app.example.test/callback"

#  Leftovers from an interrupted run.
OLD=$(rpc "$UUID" services/Applications list "" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for a in d.get('applications',[]):
    if a['name'].startswith('ZzProbe'): print(a['applicationId'])")
for I in $OLD; do rpc "$UUID" services/Applications remove ",\"applicationId\":$I" >/dev/null 2>&1; done

sec "Discovery, as a client library would do it"

D=$(curl -sk --max-time 20 "$ISS/.well-known/openid-configuration")
for K in issuer authorization_endpoint token_endpoint userinfo_endpoint jwks_uri; do
    printf '%s' "$D" | grep -q "\"$K\"" && ok "discovery publishes $K" || bad "discovery omits $K"
done
printf '%s' "$D" | python3 -c "
import json,sys
d=json.load(sys.stdin)
assert 'S256' in d.get('code_challenge_methods_supported',[])
" 2>/dev/null && ok "and requires PKCE with S256" || bad "PKCE is not advertised"

printf '%s' "$D" | python3 -c "
import json,sys
d=json.load(sys.stdin)
weak=[g for g in d.get('grant_types_supported',[]) if g in ('implicit','password')]
r=[t for t in d.get('response_types_supported',[]) if t!='code']
sys.exit(1 if (weak or r) else 0)" \
    && ok "and offers no implicit flow and no password grant" \
    || bad "a weaker flow is advertised"

J=$(curl -sk --max-time 20 "$ISS/oidc/jwks")
printf '%s' "$J" | grep -q '"kty":"RSA"' && ok "the JWKS publishes an RSA signing key" || bad "no usable JWKS" "$J"

sec "Registering an application (section 7)"

R=$(rpc "$UUID" services/Applications create ",\"name\":\"ZzProbe Accounting\",\"redirectUris\":\"$REDIRECT\",\"loginUrl\":\"https://app.example.test/\"")
APPID=$(printf '%s' "$R" | sed -n 's/.*"applicationId":\([0-9]*\).*/\1/p')
CLIENT_ID=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('clientId',''))")
CLIENT_SECRET=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('clientSecret',''))")
[ -n "$APPID" ] && [ -n "$CLIENT_ID" ] && [ -n "$CLIENT_SECRET" ] \
    && ok "an application can be registered and gets credentials" \
    || { bad "registration failed" "$R"; exit 1; }
printf '%s' "$R" | grep -qi "only time" \
    && ok "and the client secret is shown once, with a warning" || bad "no warning about the secret"

#  The secret must not be retrievable afterwards.
rpc "$UUID" services/Applications list "" | grep -qF "$CLIENT_SECRET" \
    && bad "the client secret can be read back from the application list" \
    || ok "and cannot be read back afterwards"

R=$(rpc "$UUID" services/Applications create ",\"name\":\"ZzProbe Wild\",\"redirectUris\":\"https://*.example.test/cb\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a wildcard redirect address is refused" || bad "a wildcard redirect was accepted"

R=$(rpc "$UUID" services/Applications create ",\"name\":\"ZzProbe Plain\",\"redirectUris\":\"http://app.example.test/cb\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and plain http (other than localhost) is refused" || bad "plain http was accepted"

sec "An application with no grants reaches nobody"

CHALLENGE_VERIFIER="zzprobeverifier1234567890abcdefghijklmnopqrstuvwx"
CHALLENGE=$(python3 -c "
import hashlib,base64,sys
v=sys.argv[1].encode()
print(base64.urlsafe_b64encode(hashlib.sha256(v).digest()).rstrip(b'=').decode())" "$CHALLENGE_VERIFIER")

#  Two steps, because that is what a browser does and what the server now
#  requires: fetch the login form, then post it back carrying both halves of the
#  anti-forgery token -- the cookie the form set, and the hidden field it
#  contained.  A single POST with credentials and nothing else is the login-CSRF
#  shape, and is refused; sso-csrf-test.sh is the suite that fires it deliberately.
authorize() {   # authorize <user> <pw> -> prints the Location header
    local jar form csrf
    jar=$(mktemp)
    form=$(curl -sk --max-time 30 -c "$jar" -G "$ISS/oidc/authorize" \
         --data-urlencode "client_id=$CLIENT_ID" \
         --data-urlencode "redirect_uri=$REDIRECT" \
         --data-urlencode "response_type=code" \
         --data-urlencode "scope=openid profile email groups" \
         --data-urlencode "state=xyz123" \
         --data-urlencode "nonce=n-0S6_WzA2Mj" \
         --data-urlencode "code_challenge=$CHALLENGE" \
         --data-urlencode "code_challenge_method=S256" 2>/dev/null)
    csrf=$(printf '%s' "$form" | sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' | head -1)
    curl -sk --max-time 30 -b "$jar" -o /dev/null -D - -X POST "$ISS/oidc/authorize" \
         --data-urlencode "client_id=$CLIENT_ID" \
         --data-urlencode "redirect_uri=$REDIRECT" \
         --data-urlencode "response_type=code" \
         --data-urlencode "scope=openid profile email groups" \
         --data-urlencode "state=xyz123" \
         --data-urlencode "nonce=n-0S6_WzA2Mj" \
         --data-urlencode "code_challenge=$CHALLENGE" \
         --data-urlencode "code_challenge_method=S256" \
         --data-urlencode "csrf=$csrf" \
         --data-urlencode "username=$1" \
         --data-urlencode "password=$2" 2>/dev/null
    rm -f "$jar"
}

R=$(authorize "$ADMIN" "$ADMIN_PW")
printf '%s' "$R" | grep -qi "^location:" \
    && bad "a user was issued a code for an application with no access rules" \
    || ok "with no grants, nobody is let in -- not even an administrator"

sec "Granting access, and the full flow"

rpc "$UUID" services/Applications grant ",\"applicationId\":$APPID,\"targetType\":\"ALL_USERS\"" >/dev/null
R=$(authorize "$ADMIN" "$ADMIN_PW")
LOC=$(printf '%s' "$R" | sed -n 's/^[Ll]ocation: *//p' | tr -d '\r')
CODE=$(printf '%s' "$LOC" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
[ -n "$CODE" ] && ok "a granted user is redirected back with a code" || { bad "no code issued" "$LOC"; exit 1; }
printf '%s' "$LOC" | grep -q "state=xyz123" && ok "and the state is returned unchanged" || bad "state not returned"

TOK=$(curl -sk --max-time 30 -X POST "$ISS/oidc/token" \
      --data-urlencode "grant_type=authorization_code" \
      --data-urlencode "code=$CODE" \
      --data-urlencode "redirect_uri=$REDIRECT" \
      --data-urlencode "code_verifier=$CHALLENGE_VERIFIER" \
      --data-urlencode "client_id=$CLIENT_ID" \
      --data-urlencode "client_secret=$CLIENT_SECRET")
ID_TOKEN=$(printf '%s' "$TOK" | python3 -c "import json,sys; print(json.load(sys.stdin).get('id_token',''))")
ACCESS=$(printf '%s' "$TOK" | python3 -c "import json,sys; print(json.load(sys.stdin).get('access_token',''))")
[ -n "$ID_TOKEN" ] && ok "the code is exchanged for an id_token" || { bad "no id_token" "$TOK"; exit 1; }

sec "The id_token verifies, exactly as a client library would check it"

#  The signature check needs a crypto library.  If it is absent, say so and
#  check everything else -- never report a verification FAILURE for a check that
#  could not be run.  (This test did exactly that once, on a machine without the
#  library, and the first thing it sent me to look at was the signing code.)
HAVE_CRYPTO=0
python3 -c "import cryptography" 2>/dev/null && HAVE_CRYPTO=1
[ "$HAVE_CRYPTO" = "1" ] || echo "        (python cryptography is not installed here; the signature itself is not checked)"


VERIFY=$(python3 - "$ID_TOKEN" "$J" "$ISS" "$CLIENT_ID" <<'PY'
import base64, json, sys
try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidSignature
    HAVE_CRYPTO = True
except ImportError:
    HAVE_CRYPTO = False

tok, jwks, issuer, aud = sys.argv[1], json.loads(sys.argv[2]), sys.argv[3], sys.argv[4]

def b64u(s):
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

h_b64, p_b64, s_b64 = tok.split('.')
header  = json.loads(b64u(h_b64))
payload = json.loads(b64u(p_b64))
sig     = b64u(s_b64)

problems = []
if header.get('alg') != 'RS256':
    problems.append('alg is %s' % header.get('alg'))
key = next((k for k in jwks['keys'] if k['kid'] == header.get('kid')), None)
if key is None:
    problems.append('no JWKS key matches kid %s' % header.get('kid'))
elif HAVE_CRYPTO:
    n = int.from_bytes(b64u(key['n']), 'big')
    e = int.from_bytes(b64u(key['e']), 'big')
    pub = rsa.RSAPublicNumbers(e, n).public_key()
    try:
        pub.verify(sig, ('%s.%s' % (h_b64, p_b64)).encode(),
                   padding.PKCS1v15(), hashes.SHA256())
    except InvalidSignature:
        problems.append('SIGNATURE DOES NOT VERIFY')

if payload.get('iss') != issuer:
    problems.append('iss %s != %s' % (payload.get('iss'), issuer))
if payload.get('aud') != aud:
    problems.append('aud %s != %s' % (payload.get('aud'), aud))
if payload.get('nonce') != 'n-0S6_WzA2Mj':
    problems.append('nonce not echoed')
for c in ('sub', 'exp', 'iat', 'preferred_username'):
    if c not in payload:
        problems.append('missing claim %s' % c)

print('OK' if not problems else '; '.join(problems))
print(json.dumps({k: payload.get(k) for k in ('sub','preferred_username','groups','email')}))
PY
)
V1=$(printf '%s' "$VERIFY" | head -1)
if [ "$HAVE_CRYPTO" = "1" ]; then
    [ "$V1" = "OK" ] \
        && ok "the RS256 signature verifies against the published JWKS, and iss/aud/nonce are right" \
        || bad "the id_token does not verify" "$V1"
else
    [ "$V1" = "OK" ] \
        && ok "the id_token's iss, aud, nonce and claims are right (signature not checked here)" \
        || bad "the id_token's claims are wrong" "$V1"
fi
echo "        claims: $(printf '%s' "$VERIFY" | tail -1)"

printf '%s' "$VERIFY" | tail -1 | grep -q '"groups"' \
    && ok "and the user's groups travel as a claim (group/claim mapping)" \
    || bad "no groups claim"

R=$(curl -sk --max-time 20 -H "Authorization: Bearer $ACCESS" "$ISS/oidc/userinfo")
printf '%s' "$R" | grep -q '"sub"' && ok "userinfo answers with the access token" || bad "userinfo failed" "$R"

sec "The refusals"

R=$(curl -sk --max-time 30 -X POST "$ISS/oidc/token" \
    --data-urlencode "grant_type=authorization_code" --data-urlencode "code=$CODE" \
    --data-urlencode "redirect_uri=$REDIRECT" --data-urlencode "code_verifier=$CHALLENGE_VERIFIER" \
    --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "client_secret=$CLIENT_SECRET")
printf '%s' "$R" | grep -q "invalid_grant" \
    && ok "a code cannot be used twice" || bad "a replayed code was accepted" "$R"

#  Fresh code, wrong verifier.
LOC=$(authorize "$ADMIN" "$ADMIN_PW" | sed -n 's/^[Ll]ocation: *//p' | tr -d '\r')
CODE2=$(printf '%s' "$LOC" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
R=$(curl -sk --max-time 30 -X POST "$ISS/oidc/token" \
    --data-urlencode "grant_type=authorization_code" --data-urlencode "code=$CODE2" \
    --data-urlencode "redirect_uri=$REDIRECT" --data-urlencode "code_verifier=wrong-verifier-entirely-0000000000000000" \
    --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "client_secret=$CLIENT_SECRET")
printf '%s' "$R" | grep -q "invalid_grant" \
    && ok "a wrong PKCE verifier is refused" || bad "PKCE was not enforced" "$R"

#  Fresh code, wrong client secret.
LOC=$(authorize "$ADMIN" "$ADMIN_PW" | sed -n 's/^[Ll]ocation: *//p' | tr -d '\r')
CODE3=$(printf '%s' "$LOC" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
R=$(curl -sk --max-time 30 -X POST "$ISS/oidc/token" \
    --data-urlencode "grant_type=authorization_code" --data-urlencode "code=$CODE3" \
    --data-urlencode "redirect_uri=$REDIRECT" --data-urlencode "code_verifier=$CHALLENGE_VERIFIER" \
    --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "client_secret=not-the-secret")
printf '%s' "$R" | grep -q "invalid_client" \
    && ok "a wrong client secret is refused" || bad "the client secret was not checked" "$R"

R=$(curl -sk --max-time 30 -o /dev/null -w '%{http_code}' -X POST "$ISS/oidc/authorize" \
    --data-urlencode "client_id=$CLIENT_ID" \
    --data-urlencode "redirect_uri=https://evil.example.test/steal" \
    --data-urlencode "response_type=code" --data-urlencode "code_challenge=$CHALLENGE" \
    --data-urlencode "code_challenge_method=S256")
[ "$R" = "400" ] \
    && ok "an unregistered redirect address is refused, and not redirected to (HTTP $R)" \
    || bad "an unregistered redirect was honoured" "HTTP $R"

R=$(curl -sk --max-time 30 -o /dev/null -D - -X POST "$ISS/oidc/authorize" \
    --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "redirect_uri=$REDIRECT" \
    --data-urlencode "response_type=code" --data-urlencode "username=$ADMIN" \
    --data-urlencode "password=$ADMIN_PW" 2>/dev/null)
printf '%s' "$R" | grep -qi "code=" \
    && bad "a code was issued without PKCE" \
    || ok "a request without PKCE gets no code"

R=$(authorize "$ADMIN" "definitely-not-the-password")
printf '%s' "$R" | grep -qi "^location:" \
    && bad "a wrong password produced a code" || ok "a wrong password produces no code"

sec "Access by GROUP -- the plan's own example (section 7.1)"

#  "Accounting may use Accounting System".  This is the claim section 7.1
#  actually makes, and it is not the same code path as ALL_USERS: it has to
#  reach into the group membership an administrator already maintains.
GID=$(rpc "$UUID" services/Groups list "" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for g in d.get('groups',[]):
    if g.get('name')=='ZzProbeAccounting': print(g.get('groupId','')); break")
if [ -z "$GID" ]; then
    R=$(rpc "$UUID" services/Groups create ",\"name\":\"ZzProbeAccounting\",\"description\":\"sso probe\"")
    GID=$(printf '%s' "$R" | sed -n 's/.*"groupId":\([0-9]*\).*/\1/p')
fi
[ -n "$GID" ] && ok "a group exists to grant access to (id $GID)" || bad "could not make a group"

#  Take away the blanket grant so only the group can let anyone in.
BLANKET=$(rpc "$UUID" services/Applications list "" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for a in d.get('applications',[]):
    if a['name']=='ZzProbe Accounting':
        for r in a.get('access',[]):
            if r['targetType']=='ALL_USERS': print(r['applicationAccessId'])")
for I in $BLANKET; do rpc "$UUID" services/Applications revokeGrant ",\"applicationAccessId\":$I" >/dev/null; done
rpc "$UUID" services/Applications grant ",\"applicationId\":$APPID,\"targetType\":\"GROUP\",\"targetId\":$GID" >/dev/null

#  Not yet a member: must be refused.
R=$(authorize "$ADMIN" "$ADMIN_PW")
printf '%s' "$R" | grep -qi "^location:" \
    && bad "a non-member reached an application granted only to a group" \
    || ok "a user outside the group is refused"

UID_=$(rpc "$UUID" services/Users list "" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for u in d.get('users',[]):
    if u.get('username')=='$ADMIN': print(u.get('userId','')); break")
rpc "$UUID" services/Groups setMembership ",\"groupId\":$GID,\"userId\":$UID_,\"member\":true" >/dev/null 2>&1

R=$(authorize "$ADMIN" "$ADMIN_PW")
LOC=$(printf '%s' "$R" | sed -n 's/^[Ll]ocation: *//p' | tr -d '\r')
GCODE=$(printf '%s' "$LOC" | sed -n 's/.*[?&]code=\([^&]*\).*/\1/p')
[ -n "$GCODE" ] \
    && ok "adding the user to the group lets them in -- no second permission model" \
    || bad "group membership did not grant access" "$LOC"

if [ -n "$GCODE" ]; then
    TOK2=$(curl -sk --max-time 30 -X POST "$ISS/oidc/token" \
           --data-urlencode "grant_type=authorization_code" --data-urlencode "code=$GCODE" \
           --data-urlencode "redirect_uri=$REDIRECT" --data-urlencode "code_verifier=$CHALLENGE_VERIFIER" \
           --data-urlencode "client_id=$CLIENT_ID" --data-urlencode "client_secret=$CLIENT_SECRET")
    #  NOT "GROUPS": that is a bash built-in array holding the invoking user's
    #  group ids.  Assigning to it is ignored, so the variable read back as
    #  "1000" -- this developer's own gid -- and the test reported that the
    #  id_token was missing its groups claim when the token was perfectly
    #  correct.  A test that fails for a reason outside the product is worse
    #  than no test: it sends you to debug code that was never wrong.
    GROUPS_CLAIM=$(printf '%s' "$TOK2" | python3 -c "
import json,sys,base64
t=json.load(sys.stdin).get('id_token','')
p=t.split('.')[1]
print(json.dumps(json.loads(base64.urlsafe_b64decode(p+'='*(-len(p)%4))).get('groups')))" 2>&1)
    printf '%s' "$GROUPS_CLAIM" | grep -qi "zzprobeaccounting" \
        && ok "and the group name travels in the id_token (groups: $GROUPS_CLAIM)" \
        || bad "the groups claim does not carry the group" "groups claim was: '$GROUPS_CLAIM'"
fi

#  Removing the membership takes the access away again.
rpc "$UUID" services/Groups setMembership ",\"groupId\":$GID,\"userId\":$UID_,\"member\":false" >/dev/null 2>&1
R=$(authorize "$ADMIN" "$ADMIN_PW")
printf '%s' "$R" | grep -qi "^location:" \
    && bad "removing the user from the group did not remove their access" \
    || ok "and removing them from the group takes the access away"

rpc "$UUID" services/Applications grant ",\"applicationId\":$APPID,\"targetType\":\"ALL_USERS\"" >/dev/null

sec "Disabling the application stops it"

rpc "$UUID" services/Applications update ",\"applicationId\":$APPID,\"enabled\":false" >/dev/null
R=$(authorize "$ADMIN" "$ADMIN_PW")
printf '%s' "$R" | grep -qi "code=" \
    && bad "a disabled application still issued a code" || ok "a disabled application issues no code"

sec "The launcher shows only what a user may open"

rpc "$UUID" services/Applications update ",\"applicationId\":$APPID,\"enabled\":true" >/dev/null
R=$(rpc "$UUID" services/Applications launcher "")
printf '%s' "$R" | grep -q "ZzProbe Accounting" \
    && ok "the launcher lists an application the user may use" || bad "launcher empty" "$R"

sec "Clean up"
rpc "$UUID" services/Applications remove ",\"applicationId\":$APPID" >/dev/null
[ -n "${GID:-}" ] && rpc "$UUID" services/Groups delete ",\"groupId\":$GID" >/dev/null 2>&1
LEFT=$(rpc "$UUID" services/Applications list "" | grep -c "ZzProbe" || true)
[ "$LEFT" = "0" ] && ok "probe applications removed" || bad "probe applications remain"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
