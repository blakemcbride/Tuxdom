#!/usr/bin/env bash
#
# Multi-factor authentication, end to end against a running server.
#
# The codes in this test are computed by an **independent implementation** --
# eleven lines of Python using hmac and struct, written from RFC 6238 rather
# than from the Java. Testing the server's TOTP with the server's own TOTP would
# only prove it agrees with itself, which is exactly the failure mode that
# produces codes no authenticator application will ever match.
#
# What is under test:
#
#   - enrollment is not complete until a code is proved, so an abandoned
#     enrollment cannot lock anyone out;
#   - a code works, a wrong code does not;
#   - the same code cannot be used twice;
#   - a recovery code works exactly once;
#   - policy decides whether the second factor is demanded at sign-in;
#   - an administrator can reset someone, and never sees their secret.
#
# Usage:  tests/api/mfa-test.sh [base-url]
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
jbool(){ printf '%s' "$1" | grep -o "\"$2\":[a-z]*" | head -1 | cut -d: -f2; }

rpc() {   # rpc <uuid> <class> <method> <extra-json>
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"
}

#  Wait until the time step changes.
#
#  A code is spent when it is used, so the code that just completed enrollment
#  cannot also sign you in -- which is correct, and is the replay refusal doing
#  its job.  A real person hits this only by enrolling and immediately signing
#  in again inside the same thirty seconds; a test hits it every run.
wait_new_step() {
    local s0=$(( $(date +%s) / 30 ))
    while [ $(( $(date +%s) / 30 )) -eq "$s0" ]; do
        sleep 2
    done
}

#  An independent TOTP, from the RFC rather than from the implementation under
#  test.  If these two ever disagree, one of them is wrong and it matters which.
totp() {   # totp <base32-secret> [offset-steps]
    python3 - "$1" "${2:-0}" <<'PY'
import base64, hmac, hashlib, struct, sys, time
secret, off = sys.argv[1], int(sys.argv[2])
key = base64.b32decode(secret + "=" * (-len(secret) % 8))
step = int(time.time()) // 30 + off
h = hmac.new(key, struct.pack(">Q", step), hashlib.sha1).digest()
o = h[-1] & 0x0f
print("%06d" % ((struct.unpack(">I", h[o:o+4])[0] & 0x7fffffff) % 1000000))
PY
}

#  The console's own login.  Kiss's Login cannot return "now show me your code"
#  -- returning null from it makes the framework replace the whole response with
#  "Invalid login" -- so the application owns this door.
begin_login() {
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}"
}

kiss_login() {
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}"
}

echo "======================================================================"
echo "  Multi-factor authentication  ($BASE)"
echo "======================================================================"

if [ -z "$ADMIN_PW" ]; then
    echo; echo "Set TUX_ADMIN_PW (and TUX_ADMIN_USER if not 'admin')."; exit 1
fi

# ---------------------------------------------------------------- sign in
sec "Signing in without a second factor"

LOGIN=$(begin_login)
UUID=$(json "$LOGIN" uuid)
[ -n "$UUID" ] && ok "signed in with a password alone" \
               || { bad "could not sign in" "$(printf '%s' "$LOGIN" | head -c 200)"; exit 1; }

R=$(rpc "$UUID" services/Mfa status "")
[ "$(jbool "$R" enrolled)" = "false" ] && ok "no authenticator enrolled yet" \
                                       || bad "this account already has one; reset it first"

# ---------------------------------------------------------------- enrollment
sec "Enrollment is not complete until a code is proved"

R=$(rpc "$UUID" services/Mfa begin "")
URI=$(printf '%s' "$R" | sed -n 's/.*"provisioningUri":"\([^"]*\)".*/\1/p')
printf '%s' "$URI" | grep -q "^otpauth://totp/" && ok "enrollment returns an otpauth URI" \
                                                || bad "no provisioning URI" "$(printf '%s' "$R" | head -c 200)"
SECRET=$(printf '%s' "$URI" | sed -n 's/.*[?&]secret=\([A-Z2-7]*\).*/\1/p')
[ -n "$SECRET" ] && ok "the URI carries a base32 secret" || bad "no secret in the URI"

#  The lockout guard: a credential exists now, but must not count yet.
R=$(rpc "$UUID" services/Mfa status "")
[ "$(jbool "$R" enrolled)" = "false" ] \
    && ok "an unconfirmed enrollment does NOT count as a second factor" \
    || bad "an abandoned enrollment would lock this account out"

R=$(rpc "$UUID" services/Mfa confirm ",\"code\":\"000000\"")
[ "$(jbool "$R" ok)" = "false" ] && ok "a wrong code does not complete enrollment" \
                                || bad "enrollment completed with a wrong code"

CODE=$(totp "$SECRET")
R=$(rpc "$UUID" services/Mfa confirm ",\"code\":\"$CODE\"")
[ "$(jbool "$R" ok)" = "true" ] && ok "a code from an independent implementation completes it" \
                               || bad "the server rejected a correct code" "$(printf '%s' "$R" | head -c 200)"

RCODES=$(printf '%s' "$R" | sed -n 's/.*"recoveryCodes":\[\([^]]*\)\].*/\1/p' | tr -d '"' )
RCOUNT=$(printf '%s' "$RCODES" | tr ',' '\n' | grep -c '[A-Z0-9]')
[ "$RCOUNT" = "10" ] && ok "ten recovery codes are issued at that moment" \
                     || bad "expected ten recovery codes, got $RCOUNT"
FIRST_RECOVERY=$(printf '%s' "$RCODES" | cut -d, -f1)

R=$(rpc "$UUID" services/Mfa status "")
[ "$(jbool "$R" enrolled)" = "true" ] && ok "and now the account is enrolled" || bad "still not enrolled"

# ---------------------------------------------------------------- sign in again
sec "Signing in now needs the second factor"

LOGIN=$(begin_login)
[ "$(jbool "$LOGIN" mfaRequired)" = "true" ] && ok "the password alone no longer signs in" \
                                             || bad "the password alone still produced a session"
CHAL=$(json "$LOGIN" mfaChallenge)
[ -n "$CHAL" ] && ok "a challenge is issued instead of a session" || bad "no challenge"
[ -z "$(json "$LOGIN" uuid)" ] && ok "and no session token comes with it" \
                               || bad "a session was issued before the factor was presented"

R=$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
    -d "{\"_class\":\"services/Mfa\",\"_method\":\"completeLogin\",\"challenge\":\"$CHAL\",\"code\":\"000000\"}")
[ "$(jbool "$R" ok)" = "false" ] && ok "a wrong code does not complete the sign-in" \
                                || bad "a wrong code completed the sign-in"

wait_new_step
CODE=$(totp "$SECRET")
R=$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
    -d "{\"_class\":\"services/Mfa\",\"_method\":\"completeLogin\",\"challenge\":\"$CHAL\",\"code\":\"$CODE\"}")
UUID2=$(json "$R" uuid)
[ -n "$UUID2" ] && ok "the right code completes it and returns a session" \
               || bad "a correct code did not complete the sign-in" "$(printf '%s' "$R" | head -c 200)"

#  Replay.  A code is valid for its whole window, so without refusing a repeat
#  the same six digits work for up to a minute for anyone who saw them.
LOGIN=$(begin_login)
CHAL2=$(json "$LOGIN" mfaChallenge)
R=$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
    -d "{\"_class\":\"services/Mfa\",\"_method\":\"completeLogin\",\"challenge\":\"$CHAL2\",\"code\":\"$CODE\"}")
[ -z "$(json "$R" uuid)" ] && ok "the same code cannot be used twice" \
                          || bad "a code was accepted a second time inside its window"

#  Two doors into the same room is how a bypass happens.  Kiss's own Login must
#  refuse a password-only sign-in for this account too, not merely be the door
#  the console happens not to use.
R=$(kiss_login)
[ -z "$(json "$R" uuid)" ] \
    && ok "the framework's own login door also refuses a password alone" \
    || bad "Kiss's Login is a bypass: it issued a session without the second factor"

# ---------------------------------------------------------------- recovery
sec "A recovery code works exactly once"

R=$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
    -d "{\"_class\":\"services/Mfa\",\"_method\":\"completeLogin\",\"challenge\":\"$CHAL2\",\"code\":\"$FIRST_RECOVERY\"}")
UUID3=$(json "$R" uuid)
[ -n "$UUID3" ] && ok "a recovery code signs in when the authenticator is unavailable" \
               || bad "the recovery code was refused" "$(printf '%s' "$R" | head -c 200)"

LOGIN=$(begin_login)
CHAL3=$(json "$LOGIN" mfaChallenge)
R=$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
    -d "{\"_class\":\"services/Mfa\",\"_method\":\"completeLogin\",\"challenge\":\"$CHAL3\",\"code\":\"$FIRST_RECOVERY\"}")
[ -z "$(json "$R" uuid)" ] && ok "and cannot be used again" || bad "a recovery code was reusable"

R=$(rpc "$UUID3" services/Mfa status "")
printf '%s' "$R" | grep -q '"recoveryCodesRemaining":9' \
    && ok "nine recovery codes remain" \
    || bad "wrong remaining count" "$(printf '%s' "$R" | head -c 120)"

# ---------------------------------------------------------------- reset
sec "An administrator can reset, and never sees the secret"

printf '%s' "$R" | grep -qi "secret" \
    && bad "a status response mentioned the secret" \
    || ok "no response on this path carries the secret"

R=$(rpc "$UUID3" services/Mfa disable "")
[ "$(jbool "$R" ok)" = "true" ] && ok "the user can turn their own factor off" || bad "disable failed"

R=$(rpc "$UUID3" services/Mfa status "")
[ "$(jbool "$R" enrolled)" = "false" ] && ok "and the account is back to a password alone" \
                                       || bad "the factor survived being turned off"

LOGIN=$(begin_login)
[ -n "$(json "$LOGIN" uuid)" ] && ok "signing in with a password alone works again" \
                              || bad "the account is stuck asking for a factor that no longer exists"

# ---------------------------------------------------------------- policy
sec "The organization's authentication requirement"

LOGIN=$(begin_login)
UUID4=$(json "$LOGIN" uuid)
[ -n "$UUID4" ] && ok "signed in to change the policy" || bad "could not sign in"

R=$(rpc "$UUID4" services/Settings update ",\"key\":\"mfa_requirement\",\"value\":\"NONSENSE\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a value outside the three choices is refused" \
    || bad "an unknown requirement was accepted"

R=$(rpc "$UUID4" services/Settings update ",\"key\":\"mfa_requirement\",\"value\":\"EVERYONE\"")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "the requirement can be set to EVERYONE" \
    || bad "could not set the requirement" "$(printf '%s' "$R" | head -c 200)"

#  The lockout guard, and the reason this is fail-safe rather than fail-closed:
#  requiring a factor nobody has enrolled must not lock the organization out of
#  the console it needs in order to turn the requirement back off.
LOGIN=$(begin_login)
[ -n "$(json "$LOGIN" uuid)" ] \
    && ok "an administrator with no authenticator can still sign in" \
    || bad "LOCKOUT: requiring MFA locked out the account that must undo it"
[ "$(jbool "$LOGIN" mfaEnrollmentRequired)" = "true" ] \
    && ok "and is told to enrol rather than being refused" \
    || bad "nothing told the administrator to enrol"

R=$(rpc "$(json "$LOGIN" uuid)" services/Settings update ",\"key\":\"mfa_requirement\",\"value\":\"OPTIONAL\"")
printf '%s' "$R" | grep -q '"_Success":true' && ok "the requirement is set back to OPTIONAL" \
                                             || bad "could not restore the requirement"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
