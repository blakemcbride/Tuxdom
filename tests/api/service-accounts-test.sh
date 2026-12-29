#!/usr/bin/env bash
#
# Service accounts and scoped API credentials.
#
# Version 2 plan sections 31 and 32.  What this file is really checking is a set
# of REFUSALS, because that is where the value of the feature lies:
#
#   - a service account cannot log in anywhere (section 31).  Checked by its
#     absence from the things that produce logins, not by asking a flag;
#   - a token is shown once and is not recoverable afterwards (section 32).
#     Checked by looking for it everywhere it might have leaked;
#   - a credential can only do what its scopes allow, and revocation is
#     immediate.
#
# Usage:  tests/api/service-accounts-test.sh [base-url] [api-base-url]
#
set -uo pipefail

BASE="${1:-http://localhost:8701}"
APIBASE="${2:-$BASE}"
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
api() {   # api <token> <path> [extra curl args]
    curl -sk --max-time 30 -H "Authorization: Bearer $1" "$APIBASE/api/public$2"
}
api_status() {
    curl -sk --max-time 30 -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $1" "$APIBASE/api/public$2"
}

echo "======================================================================"
echo "  Service accounts and API credentials  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(login_as "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

#  Leftovers from an interrupted run.
OLD=$(rpc "$UUID" services/ServiceAccounts list "" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for a in d.get('accounts',[]):
    if a.get('name','').startswith('zz-probe'): print(a['serviceAccountId'])")
for I in $OLD; do rpc "$UUID" services/ServiceAccounts remove ",\"serviceAccountId\":$I" >/dev/null 2>&1; done

sec "Every API permission is read-only (section 32)"

R=$(rpc "$UUID" services/ServiceAccounts scopes "")
printf '%s' "$R" | grep -q '"inventory:read"' \
    && ok "the scope catalogue offers the plan's own example" || bad "no scope catalogue"
WRITE=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
bad=[s['name'] for s in d.get('scopes',[]) if not s['name'].endswith(':read')]
print(','.join(bad) or 'none')")
[ "$WRITE" = "none" ] \
    && ok "and there is no write permission to grant, deliberately" \
    || bad "a write scope exists" "$WRITE"

sec "A service account is not a person"

R=$(rpc "$UUID" services/ServiceAccounts create ",\"name\":\"zz-probe-backup\",\"purpose\":\"nightly backups\"")
SID=$(printf '%s' "$R" | sed -n 's/.*"serviceAccountId":\([0-9]*\).*/\1/p')
[ -n "$SID" ] && ok "a service account can be created (id $SID)" || { bad "could not create" "$R"; exit 1; }

R=$(rpc "$UUID" services/ServiceAccounts create ",\"name\":\"zz-probe-nopurpose\",\"purpose\":\"\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "one without a stated purpose is refused" \
    || bad "a service account with no purpose was accepted"

#  THE structural check.  A service account must not appear anywhere that
#  produces a login: not in the user list, and not in any computer's policy.
R=$(rpc "$UUID" services/Users list "")
printf '%s' "$R" | grep -q "zz-probe-backup" \
    && bad "the service account appears in the list of people -- it could be granted a login" \
    || ok "it does not appear among users, so nothing can grant it a login"

CID=$(rpc "$UUID" services/Computers list "" | python3 -c "
import json,sys
d=json.load(sys.stdin); cs=d.get('computers',[])
print(cs[0].get('computerId','') if cs else '')")
if [ -n "$CID" ]; then
    R=$(rpc "$UUID" services/Computers effectivePolicy ",\"computerId\":$CID" 2>/dev/null)
    printf '%s' "$R" | grep -q "zz-probe-backup" \
        && bad "the service account reached a computer's policy" \
        || ok "and it is absent from the policy computers actually receive"
fi

R=$(rpc "$UUID" services/ServiceAccounts list "")
printf '%s' "$R" | grep -q '"canLogIn":false' \
    && ok "and the console is told plainly that it cannot log in" || bad "canLogIn not reported"
printf '%s' "$R" | grep -q '"kind":"SERVICE_ACCOUNT"' \
    && ok "and identified as a non-human identity" || bad "not identified as a service account"

sec "A token is shown once"

R=$(rpc "$UUID" services/ServiceAccounts issueCredential ",\"serviceAccountId\":$SID,\"name\":\"Inventory Export\",\"scopes\":\"inventory:read\"")
TOKEN=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token',''))")
[ -n "$TOKEN" ] && ok "a credential is issued and the token returned once" || { bad "no token issued" "$R"; exit 1; }
printf '%s' "$R" | grep -qi "only time" \
    && ok "with a warning that it will not be shown again" || bad "no warning given"

#  Now look for the token everywhere it could have leaked.
LEAK=0
rpc "$UUID" services/ServiceAccounts list "" | grep -qF "$TOKEN" && LEAK=1
rpc "$UUID" services/Audit list ",\"limit\":50" 2>/dev/null | grep -qF "$TOKEN" && LEAK=1
[ "$LEAK" = "0" ] \
    && ok "and the token appears in no listing and no audit record" \
    || bad "the token was found stored somewhere -- it must not be recoverable"

R=$(rpc "$UUID" services/ServiceAccounts list "")
printf '%s' "$R" | grep -q '"tokenPrefix"' \
    && ok "only a short prefix is kept, to tell credentials apart" || bad "no prefix shown"

sec "The credential works, and only within its scope"

S=$(api_status "$TOKEN" "/inventory")
[ "$S" = "200" ] && ok "inventory:read reads the inventory (HTTP $S)" || bad "the granted scope was refused" "HTTP $S"

R=$(api "$TOKEN" "/whoami")
printf '%s' "$R" | grep -q "zz-probe-backup" \
    && ok "and the API says which service account it belongs to" || bad "whoami wrong" "$R"

S=$(api_status "$TOKEN" "/users")
[ "$S" = "403" ] \
    && ok "a scope it was NOT given is refused (HTTP $S)" \
    || bad "a credential reached an endpoint outside its scope" "HTTP $S"

S=$(api_status "not-a-real-token" "/inventory")
[ "$S" = "401" ] && ok "an invented token is refused (HTTP $S)" || bad "a bad token was accepted" "HTTP $S"

S=$(api_status "$TOKEN" "/nonexistent")
[ "$S" = "404" ] && ok "an unknown endpoint is 404, not a server error (HTTP $S)" || bad "unexpected status" "HTTP $S"

sec "Disabling and revoking take effect immediately"

CREDID=$(rpc "$UUID" services/ServiceAccounts list "" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for a in d.get('accounts',[]):
    if a['name']=='zz-probe-backup':
        for c in a.get('credentials',[]): print(c['apiCredentialId']); break")

rpc "$UUID" services/ServiceAccounts update ",\"serviceAccountId\":$SID,\"enabled\":false" >/dev/null
S=$(api_status "$TOKEN" "/inventory")
[ "$S" = "401" ] \
    && ok "disabling the account stops its credentials at once (HTTP $S)" \
    || bad "a disabled service account still worked" "HTTP $S"

rpc "$UUID" services/ServiceAccounts update ",\"serviceAccountId\":$SID,\"enabled\":true" >/dev/null
S=$(api_status "$TOKEN" "/inventory")
[ "$S" = "200" ] && ok "and re-enabling restores it (HTTP $S)" || bad "re-enabling did not work" "HTTP $S"

rpc "$UUID" services/ServiceAccounts revokeCredential ",\"apiCredentialId\":$CREDID" >/dev/null
S=$(api_status "$TOKEN" "/inventory")
[ "$S" = "401" ] \
    && ok "revoking a credential stops it at once (HTTP $S)" \
    || bad "a revoked credential still worked" "HTTP $S"

sec "Expiry"

R=$(rpc "$UUID" services/ServiceAccounts issueCredential ",\"serviceAccountId\":$SID,\"name\":\"Expired\",\"scopes\":\"inventory:read\",\"expires\":\"2020-01-01\"")
OLDTOK=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('token',''))")
if [ -n "$OLDTOK" ]; then
    S=$(api_status "$OLDTOK" "/inventory")
    [ "$S" = "401" ] && ok "a credential past its expiry is refused (HTTP $S)" \
                     || bad "an expired credential worked" "HTTP $S"
fi

R=$(rpc "$UUID" services/ServiceAccounts issueCredential ",\"serviceAccountId\":$SID,\"name\":\"NoScopes\",\"scopes\":\"\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a credential with no permissions is refused" || bad "a useless credential was issued"

R=$(rpc "$UUID" services/ServiceAccounts issueCredential ",\"serviceAccountId\":$SID,\"name\":\"Bogus\",\"scopes\":\"everything:write\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and an invented permission is refused" || bad "an unknown scope was accepted"

sec "Clean up"
rpc "$UUID" services/ServiceAccounts remove ",\"serviceAccountId\":$SID" >/dev/null
LEFT=$(rpc "$UUID" services/ServiceAccounts list "" | grep -c "zz-probe" || true)
[ "$LEFT" = "0" ] && ok "probe accounts removed" || bad "probe accounts remain"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
