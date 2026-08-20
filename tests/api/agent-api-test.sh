#!/usr/bin/env bash
#
# End-to-end test of the machine-facing API (/api/v1).
#
# This exercises the same wire protocol the C agent implements, using only
# openssl and curl.  Keeping an independent implementation of the protocol is
# deliberate: if the agent and the server are both wrong in the same way, a test
# written against the agent would still pass.
#
# Usage:  tests/api/agent-api-test.sh [base-url]
#
set -u

BASE="${1:-http://localhost:8001}"
WORK="$(mktemp -d)"
#  ONE exit trap for the whole suite.  bash does not stack them -- a second
#  `trap ... EXIT` anywhere below would silently replace this one and the
#  temporary directory would never be removed.  Anything else needing cleanup
#  sets a variable this reads, rather than installing its own trap.
CID=""
cleanup_all() {
    rm -rf "$WORK"
    #  The computer this run enrolled.  Six of these had accumulated on the test
    #  server before anybody looked -- each one counted in the fleet totals and
    #  in "computers that have not checked in", so the console's own dashboard
    #  was reporting this suite's litter as if it were the organization's.
    if [ -n "$CID" ]; then
        rpc services/Computers remove ",\"computerId\":$CID" >/dev/null 2>&1
    fi
    true
}
trap cleanup_all EXIT

PASS=0
FAIL=0

ok()   { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad()  { echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL+1)); }
head_() { echo; echo "== $1"; }

json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p"; }
jnum() { printf '%s' "$1" | sed -n "s/.*\"$2\":\\([0-9-]*\\).*/\\1/p"; }

b64()    { openssl base64 -A; }
b64d()   { openssl base64 -d -A; }

# -------------------------------------------------------------------------
head_ "Administrator login"

#  TUX_ADMIN_PW wins when set, so this suite can run against a real installation
#  and not only against the machine that wrote the bootstrap file.
ADMIN_PW="${TUX_ADMIN_PW:-$(sed -n 's/^Password: //p' admin/src/main/backend/first-admin-password.txt 2>/dev/null)}"
if [ -z "$ADMIN_PW" ]; then
    bad "read bootstrap password" "admin/src/main/backend/first-admin-password.txt not found"
    echo; echo "PASS=$PASS FAIL=$FAIL"; exit 1
fi

LOGIN=$(curl -sk -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}")
UUID=$(json "$LOGIN" uuid)
if [ -n "$UUID" ]; then ok "admin logged into the console"; else bad "admin login" "$LOGIN"; fi

rpc() {   # rpc <class> <method> <extra-json>
    curl -sk -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"
}

# -------------------------------------------------------------------------
head_ "Create a central user"

MARY_PW="mary-test-password-1"
R=$(rpc services/Users create ",\"username\":\"mary\",\"displayName\":\"Mary Chen\",\"email\":\"mary@example.com\",\"password\":\"$MARY_PW\",\"isAdmin\":false")
MARY_ID=$(jnum "$R" userId)

if [ -n "$MARY_ID" ]; then
    ok "created user mary (id $MARY_ID)"
else
    # The test is re-runnable against a database that already has mary.  Look her
    # up, re-enable, and reset the password so the rest of the run starts from a
    # known state.  A test that only passes on a virgin database is a test that
    # stops being run.
    case "$R" in
        *"already a user named"*)
            L=$(rpc services/Users list ",\"search\":\"mary\"")
            MARY_ID=$(printf '%s' "$L" | sed -n 's/.*"username":"mary"[^}]*"userId":\([0-9]*\).*/\1/p')
            [ -z "$MARY_ID" ] && MARY_ID=$(printf '%s' "$L" | sed -n 's/.*"userId":\([0-9]*\)[^}]*"username":"mary".*/\1/p')
            if [ -n "$MARY_ID" ]; then
                rpc services/Users setEnabled ",\"userId\":$MARY_ID,\"enabled\":true" >/dev/null
                rpc services/Users setPassword ",\"userId\":$MARY_ID,\"password\":\"$MARY_PW\"" >/dev/null
                ok "reused existing user mary (id $MARY_ID)"
            else
                bad "could not locate existing mary" "$L"
            fi
            ;;
        *) bad "create mary" "$R" ;;
    esac
fi

if [ -z "$MARY_ID" ]; then
    echo; echo "Cannot continue without a test user."; echo "PASS=$PASS FAIL=$FAIL"; exit 1
fi

R=$(rpc services/Users create ",\"username\":\"Bad Name\",\"displayName\":\"x\",\"password\":\"whatever1\"")
case "$R" in
    *"not a valid login name"*) ok "invalid login name rejected" ;;
    *) bad "invalid login name should be rejected" "$R" ;;
esac

# -------------------------------------------------------------------------
head_ "Enrollment"

R=$(rpc services/Computers createEnrollmentCode ",\"note\":\"test machine\"")
CODE=$(json "$R" code)
if [ -n "$CODE" ]; then ok "enrollment code issued ($CODE)"; else bad "enrollment code" "$R"; fi

CANON=$(printf '%s' "$CODE" | tr -d '-' | tr '[:lower:]' '[:upper:]')

# Machine identity: raw 32-byte Ed25519 key pair.
openssl genpkey -algorithm ed25519 -out "$WORK/machine.pem" 2>/dev/null
# The raw public key is the last 32 bytes of the DER SubjectPublicKeyInfo.
openssl pkey -in "$WORK/machine.pem" -pubout -outform DER 2>/dev/null | tail -c 32 > "$WORK/pub.raw"
MACHINE_PUB=$(b64 < "$WORK/pub.raw")
NONCE=$(openssl rand 16 | b64)
#  A real server pins its TLS certificate: the joining computer must report the
#  digest of the certificate it was served, and enrollment is refused if it does
#  not match -- that check is what makes an intercepted join fail rather than
#  succeed quietly.  The development server has no TlsCertificateFile and
#  explicitly allows an empty value, which is why this was hardcoded empty and
#  why the suite could only ever run there.
#
#  Against an https server, compute it the way the agent does: SHA-256 of the
#  DER form of whatever certificate the connection actually presented.
CERT_DIGEST=""
case "$BASE" in
    https://*)
        HOSTPORT=$(printf '%s' "$BASE" | sed 's|^https://||; s|/.*$||')
        CERT_DIGEST=$(echo | openssl s_client -connect "$HOSTPORT" 2>/dev/null \
                      | openssl x509 -outform der 2>/dev/null \
                      | sha256sum | cut -d' ' -f1)
        if [ -z "$CERT_DIGEST" ]; then
            bad "could not read the server's TLS certificate" \
                "enrollment cannot be tested without it"
        fi
        ;;
esac

# clientTag = HMAC-SHA256(code, "tuxdom-join-client\n<cert>\n<nonce>\n<pubkey>")
hmac_b64() {  # hmac_b64 <key> <message>
    printf '%s' "$2" | openssl dgst -sha256 -hmac "$1" -binary | b64
}
CLIENT_MSG=$(printf 'tuxdom-join-client\n%s\n%s\n%s' "$CERT_DIGEST" "$NONCE" "$MACHINE_PUB")
CLIENT_TAG=$(hmac_b64 "$CANON" "$CLIENT_MSG")

ENROLL=$(curl -sk -X POST "$BASE/api/v1/enroll" -H 'Content-Type: application/json' -d "{
  \"enrollmentCode\":\"$CODE\",
  \"certDigest\":\"$CERT_DIGEST\",
  \"clientNonce\":\"$NONCE\",
  \"machinePublicKey\":\"$MACHINE_PUB\",
  \"clientTag\":\"$CLIENT_TAG\",
  \"hostname\":\"test-workstation\",
  \"osName\":\"Fedora Linux\",
  \"osVersion\":\"44\",
  \"agentVersion\":\"0.1.0\"
}")

MACHINE_ID=$(json "$ENROLL" machineId)
SERVER_TAG=$(json "$ENROLL" serverTag)
SIGNING_KEY=$(json "$ENROLL" policySigningKey)
if [ -n "$MACHINE_ID" ]; then ok "computer enrolled ($MACHINE_ID)"; else bad "enroll" "$ENROLL"; fi

#  Permit the test user on the computer that was just enrolled.
#
#  Without this the agent endpoints answer perfectly correctly and the suite
#  reads as broken: authentication is refused and the policy contains no users,
#  because nobody has been granted the use of a brand-new machine.  On the
#  development database some pre-existing rule happened to cover it, which is
#  why this was never needed there -- the suite was quietly depending on another
#  test's leftovers.
#  By machineId, NOT by hostname.  Every run of this suite enrols another
#  computer called "test-workstation", so a hostname lookup finds the OLDEST
#  one -- the rule then lands on a machine from some previous run while the one
#  just enrolled still has nobody permitted on it.  That produced a suite that
#  passed and failed alternately, for a reason nothing in its output named.
CID=$(rpc services/Computers list "" | MACHINE_ID="$MACHINE_ID" python3 -c "
import json,os,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
want = os.environ.get('MACHINE_ID')
for c in d.get('computers', []):
    if c.get('machineId') == want:
        print(c.get('computerId')); break")
if [ -n "$CID" ] && [ -n "$MARY_ID" ]; then
    R=$(rpc services/Access create ",\"permission\":\"LOGIN\",\"subjects\":[{\"type\":\"USER\",\"id\":$MARY_ID}],\"targets\":[{\"type\":\"COMPUTER\",\"id\":$CID}]")
    printf '%s' "$R" | grep -q '"_Success":true' \
        && ok "the test user is permitted to log in to it" \
        || bad "could not permit the user on the enrolled computer" "$R"

else
    bad "could not find the enrolled computer to grant access on" "hostname=test-workstation"
fi

# The server proves it knew the code too, bound to the same certificate digest.
SERVER_MSG=$(printf 'tuxdom-join-server\n%s\n%s\n%s' "$CERT_DIGEST" "$NONCE" "$MACHINE_ID")
EXPECT_TAG=$(hmac_b64 "$CANON" "$SERVER_MSG")
if [ "$SERVER_TAG" = "$EXPECT_TAG" ]; then
    ok "server proved knowledge of the enrollment code"
else
    bad "server tag mismatch" "expected $EXPECT_TAG got $SERVER_TAG"
fi
if [ -n "$SIGNING_KEY" ]; then ok "policy signing key delivered"; else bad "signing key" "$ENROLL"; fi

# Single use.
REUSE=$(curl -sk -X POST "$BASE/api/v1/enroll" -H 'Content-Type: application/json' -d "{
  \"enrollmentCode\":\"$CODE\",\"certDigest\":\"$CERT_DIGEST\",\"clientNonce\":\"$NONCE\",
  \"machinePublicKey\":\"$MACHINE_PUB\",\"clientTag\":\"$CLIENT_TAG\",\"hostname\":\"thief\"}")
case "$REUSE" in
    *"not valid"*) ok "enrollment code is single-use" ;;
    *) bad "enrollment code was reusable" "$REUSE" ;;
esac

# -------------------------------------------------------------------------
head_ "Signed machine requests"

# canonical = METHOD \n PATH \n TIMESTAMP \n NONCE \n SHA256(body in hex)
#
# openssl pkeyutl -rawin refuses a pipe ("unable to determine file size for
# oneshot operation"), so the canonical string goes through a real file.
ed_sign() {   # ed_sign <string> -> base64 signature
    printf '%s' "$1" > "$WORK/canon.bin"
    openssl pkeyutl -sign -inkey "$WORK/machine.pem" -rawin -in "$WORK/canon.bin" -out "$WORK/canon.sig" 2>/dev/null
    b64 < "$WORK/canon.sig"
}

sign_call() {   # sign_call <method> <path> <body>  -> emits curl args, one per line
    local method="$1" path="$2" body="$3"
    local ts nonce bodyhash canon sig
    ts=$(date +%s)
    nonce=$(openssl rand 16 | b64)
    bodyhash=$(printf '%s' "$body" | openssl dgst -sha256 -hex | sed 's/^.*= //')
    canon=$(printf '%s\n%s\n%s\n%s\n%s' "$method" "$path" "$ts" "$nonce" "$bodyhash")
    sig=$(ed_sign "$canon")
    printf -- '-H\nX-SD-Machine: %s\n-H\nX-SD-Timestamp: %s\n-H\nX-SD-Nonce: %s\n-H\nX-SD-Signature: %s\n-H\nX-SD-Agent-Version: 0.1.0\n' \
           "$MACHINE_ID" "$ts" "$nonce" "$sig"
}

call_signed() {  # call_signed <method> <path> <body>
    local method="$1" path="$2" body="$3"
    local args
    mapfile -t args < <(sign_call "$method" "$path" "$body")
    if [ "$method" = "GET" ]; then
        curl -sk -X GET "$BASE$path" "${args[@]}"
    else
        curl -sk -X POST "$BASE$path" -H 'Content-Type: application/json' "${args[@]}" -d "$body"
    fi
}

CHK=$(call_signed POST /api/v1/checkin '{"agentVersion":"0.1.0","osName":"Fedora Linux"}')
case "$CHK" in
    *'"ok":true'*) ok "signed check-in accepted" ;;
    *) bad "check-in" "$CHK" ;;
esac

POL=$(call_signed GET /api/v1/policy '')
case "$POL" in
    *'"policy":"'*) ok "policy delivered" ;;
    *) bad "policy fetch" "$POL" ;;
esac

# Verify the policy signature over exactly the transmitted bytes.
POLICY_B64=$(json "$POL" policy)
POLICY_SIG=$(json "$POL" signature)
printf '%s' "$POLICY_B64" | b64d > "$WORK/policy.json"
printf '%s' "$POLICY_SIG" | b64d > "$WORK/policy.sig"
# Rebuild the server's raw public key into a usable PEM (prefix + 32 raw bytes).
printf '\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00' > "$WORK/spki.der"
printf '%s' "$SIGNING_KEY" | b64d >> "$WORK/spki.der"
openssl pkey -pubin -inform DER -in "$WORK/spki.der" -out "$WORK/serverpub.pem" 2>/dev/null
if openssl pkeyutl -verify -pubin -inkey "$WORK/serverpub.pem" -rawin \
       -in "$WORK/policy.json" -sigfile "$WORK/policy.sig" >/dev/null 2>&1; then
    ok "policy signature verifies against the enrollment-delivered key"
else
    bad "policy signature" "verification failed"
fi

if grep -q '"name":"mary"' "$WORK/policy.json"; then
    ok "mary is present in the effective policy"
else
    bad "policy contents" "$(head -c 300 "$WORK/policy.json")"
fi
if grep -q '"name":"tuxdom-sudo"' "$WORK/policy.json"; then
    ok "synthetic sudo group present (empty in Phase 0)"
else
    bad "sudo group missing" "$(head -c 300 "$WORK/policy.json")"
fi

# -------------------------------------------------------------------------
head_ "Authentication"

AUTH=$(call_signed POST /api/v1/authenticate "{\"username\":\"mary\",\"password\":\"$MARY_PW\"}")
case "$AUTH" in
    *'"authenticated":true'*) ok "mary authenticated with the correct password" ;;
    *) bad "authenticate mary" "$AUTH" ;;
esac

AUTH=$(call_signed POST /api/v1/authenticate '{"username":"mary","password":"wrong"}')
case "$AUTH" in
    *'"authenticated":false'*) ok "wrong password rejected" ;;
    *) bad "wrong password should fail" "$AUTH" ;;
esac

AUTH=$(call_signed POST /api/v1/authenticate '{"username":"nobody","password":"x"}')
case "$AUTH" in
    *'"authenticated":false'*) ok "unknown user rejected" ;;
    *) bad "unknown user should fail" "$AUTH" ;;
esac

# -------------------------------------------------------------------------
head_ "Replay and tampering"

# Reuse one signed request verbatim -- must be refused the second time.
TS=$(date +%s); NONCE2=$(openssl rand 16 | b64)
BODY='{"username":"mary"}'
BH=$(printf '%s' "$BODY" | openssl dgst -sha256 -hex | sed 's/^.*= //')
CANON=$(printf 'POST\n/api/v1/authorize\n%s\n%s\n%s' "$TS" "$NONCE2" "$BH")
SIG=$(ed_sign "$CANON")
replay() {
    curl -sk -X POST "$BASE/api/v1/authorize" -H 'Content-Type: application/json' \
      -H "X-SD-Machine: $MACHINE_ID" -H "X-SD-Timestamp: $TS" -H "X-SD-Nonce: $NONCE2" \
      -H "X-SD-Signature: $SIG" -d "$BODY"
}
R1=$(replay); R2=$(replay)
case "$R1" in *'"ok":true'*) ok "first signed request accepted" ;; *) bad "authorize" "$R1" ;; esac
case "$R2" in *"already been seen"*) ok "replayed request refused" ;; *) bad "replay was accepted" "$R2" ;; esac

# Body tampering must break the signature.
TAMPER=$(curl -sk -X POST "$BASE/api/v1/authorize" -H 'Content-Type: application/json' \
      -H "X-SD-Machine: $MACHINE_ID" -H "X-SD-Timestamp: $(date +%s)" -H "X-SD-Nonce: $(openssl rand 16 | b64)" \
      -H "X-SD-Signature: $SIG" -d '{"username":"root"}')
case "$TAMPER" in
    *"signature is not valid"*) ok "tampered body rejected" ;;
    *) bad "tampered body accepted" "$TAMPER" ;;
esac

# Stale timestamp.
OLDTS=$(( $(date +%s) - 600 )); NONCE3=$(openssl rand 16 | b64)
CANON=$(printf 'POST\n/api/v1/authorize\n%s\n%s\n%s' "$OLDTS" "$NONCE3" "$BH")
SIG3=$(ed_sign "$CANON")
STALE=$(curl -sk -X POST "$BASE/api/v1/authorize" -H 'Content-Type: application/json' \
      -H "X-SD-Machine: $MACHINE_ID" -H "X-SD-Timestamp: $OLDTS" -H "X-SD-Nonce: $NONCE3" \
      -H "X-SD-Signature: $SIG3" -d "$BODY")
case "$STALE" in
    *"clock is off"*) ok "stale timestamp rejected with an actionable message" ;;
    *) bad "stale timestamp accepted" "$STALE" ;;
esac

# Unsigned request.
UNSIGNED=$(curl -sk -X POST "$BASE/api/v1/policy" -d '{}')
case "$UNSIGNED" in
    *"not signed"*) ok "unsigned request rejected" ;;
    *) bad "unsigned request accepted" "$UNSIGNED" ;;
esac

# -------------------------------------------------------------------------
head_ "Central disable"

R=$(rpc services/Users setEnabled ",\"userId\":$MARY_ID,\"enabled\":false")
AUTH=$(call_signed POST /api/v1/authenticate "{\"username\":\"mary\",\"password\":\"$MARY_PW\"}")
case "$AUTH" in
    *'"authenticated":false'*) ok "disabled user cannot authenticate" ;;
    *) bad "disabled user still authenticated" "$AUTH" ;;
esac

POL=$(call_signed GET /api/v1/policy '')
printf '%s' "$(json "$POL" policy)" | b64d > "$WORK/policy2.json"
if grep -q '"name":"mary"' "$WORK/policy2.json"; then
    bad "disabled user still in policy" "$(head -c 200 "$WORK/policy2.json")"
else
    ok "disabled user removed from the effective policy"
fi

rpc services/Users setEnabled ",\"userId\":$MARY_ID,\"enabled\":true" >/dev/null

# -------------------------------------------------------------------------
head_ "Rate limiting"

# Start from a clean counter.  Earlier sections in this run already failed
# authentication for mary a couple of times, and a success is what clears the
# backoff -- so without this the test would be counting somebody else's
# failures and reporting the limiter as too aggressive.
call_signed POST /api/v1/authenticate "{\"username\":\"mary\",\"password\":\"$MARY_PW\"}" >/dev/null

# Free attempts first, then a growing backoff.  A user who mistypes their
# password twice should notice nothing at all.
FIRST_BLOCK=""
for i in 1 2 3 4 5 6 7 8; do
    R=$(call_signed POST /api/v1/authenticate '{"username":"mary","password":"wrong-on-purpose"}')
    case "$R" in
        *"Too many failed attempts"*) FIRST_BLOCK="$i"; break ;;
    esac
done
if [ -n "$FIRST_BLOCK" ] && [ "$FIRST_BLOCK" -gt 3 ]; then
    ok "repeated failures are throttled, after $((FIRST_BLOCK - 1)) free attempts"
elif [ -n "$FIRST_BLOCK" ]; then
    bad "throttled too eagerly (at attempt $FIRST_BLOCK); ordinary typos should be free"
else
    bad "brute force was never throttled"
fi

R=$(call_signed POST /api/v1/authenticate '{"username":"mary","password":"wrong-on-purpose"}')
case "$R" in
    *'"retryAfterSeconds"'*) ok "the refusal says how long to wait" ;;
    *) bad "no retry hint in the throttled response" "$R" ;;
esac

# Throttling must never disguise itself as a wrong password in the audit log --
# an administrator investigating needs to tell them apart.
R=$(rpc services/Audit search ",\"eventType\":\"LOGIN_THROTTLED\",\"hours\":1,\"max\":10")
case "$R" in
    *LOGIN_THROTTLED*) ok "throttling is audited under its own event type" ;;
    *) bad "throttling not audited" "$(printf '%s' "$R" | head -c 160)" ;;
esac

# Signature-authenticated endpoints must keep working while a password is being
# hammered.  Cutting a machine off from its policy would turn a nuisance into an
# outage, which is why only password paths are limited.
CHK=$(call_signed POST /api/v1/checkin '{"agentVersion":"0.1.0"}')
case "$CHK" in
    *'"ok":true'*) ok "check-in is unaffected by the password backoff" ;;
    *) bad "throttling leaked onto the signed API" "$CHK" ;;
esac
POL=$(call_signed GET /api/v1/policy '')
case "$POL" in
    *'"policy":"'*) ok "policy fetch is unaffected too" ;;
    *) bad "policy fetch was throttled" "$POL" ;;
esac

# -------------------------------------------------------------------------
head_ "Machine revocation"

# NEVER revoke without knowing exactly which machine.
#
# This has now gone wrong twice, in two different ways, and both times the
# damage was the same: a real computer in the fleet had its credential revoked
# by a test, and went on failing every check-in until somebody re-enrolled it by
# hand.
#
#   1. A greedy sed over the whole response picked whichever computerId appeared
#      first.  That was fixed by splitting the array one object per line.
#
#   2. `grep -F "$MACHINE_ID"` with an EMPTY MACHINE_ID matches every line, so
#      head -1 picked the first computer in the fleet.  MACHINE_ID is empty
#      whenever enrollment failed earlier in the run -- which is exactly when
#      the suite is already unhappy and least likely to be read carefully.  On
#      this test server that revoked sd-acct1, and the next acceptance run
#      reported that Git would not install and Bob could not SSH: two "product
#      failures" that were nothing of the kind.
#
# So the guard is on the input, before the search, not on its result.
if [ -z "${MACHINE_ID:-}" ]; then
    bad "no machine was enrolled, so revocation cannot be tested" \
        "skipped deliberately: searching for an empty machine id matches every computer"
else
    R=$(rpc services/Computers list "")
    # One object per line, then match this run's machine id exactly.
    CID=$(printf '%s' "$R" | tr '{' '\n' | grep -F "$MACHINE_ID" | sed -n 's/.*"computerId":\([0-9]*\).*/\1/p' | head -1)
    if [ -z "$CID" ]; then
        bad "could not find the enrolled computer in the list" "$(printf '%s' "$R" | head -c 200)"
    else
        rpc services/Computers setEnabled ",\"computerId\":$CID,\"enabled\":false" >/dev/null
    fi
fi

REVOKED=$(call_signed GET /api/v1/policy '')
case "$REVOKED" in
    *"not enrolled"*|*"no active credential"*|*"revoked"*)
        ok "revoked machine is refused" ;;
    *) bad "revoked machine still served" "$REVOKED" ;;
esac

echo
echo "======================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================"
[ "$FAIL" -eq 0 ]
