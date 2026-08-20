#!/usr/bin/env bash
#
# Phase 4: the failures that name the wrong cause.
#
# Every finding this suite checks exists because its natural symptom points
# somewhere else, and an administrator without it debugs the wrong thing:
#
#   a drifting clock          reports as "your credentials are wrong"
#   a silent exporter         reports as a network problem
#   a share with no rules     reports as a permissions problem on the client
#   a share nobody mounts     reports as nothing at all, and quietly does nothing
#
# Usage:  TUX_ADMIN_PW=... tests/vm/operations-phase4-test.sh [server-url]
#
set -uo pipefail

BASE="${1:-https://192.168.122.70:8443}"
SERVER_IP=$(printf '%s' "$BASE" | sed 's|^https\?://||; s|:.*$||')
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"
KEY="${TUX_SSH_KEY:-/tmp/sd-phase7/demo_key}"
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec() { echo; echo "== $1"; }
s_()  { timeout 300 ssh -n -i "$KEY" $SSHO root@"$SERVER_IP" "$@" 2>/dev/null; }
json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
rpc() { curl -sk --max-time 180 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
             -d "{\"_uuid\":\"$UUID\",\"_class\":\"$1\",\"_method\":\"$2\"$3}"; }

echo "======================================================================"
echo "  Operations: are the misleading failures reported plainly?"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }
UUID=$(json "$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

sec "Clock drift, measured from what agents already send"

#  No new data is collected for this: every signed request carries the agent's
#  own timestamp because the signature covers it to stop replays.
MEASURED=$(s_ "sudo -u postgres psql -d tuxdom -tAc \"select count(*) from computer where clock_offset_seconds is not null\"" | tr -d ' ')
[ "${MEASURED:-0}" -gt 0 ] \
    && ok "the server records how far each computer's clock is from its own ($MEASURED measured)" \
    || bad "no clock offsets are recorded" "the header is sent; the server is not reading it"

#  Pretend one has drifted, and require that it is reported by name.
s_ "sudo -u postgres psql -d tuxdom -c \"update computer set clock_offset_seconds = 400 where hostname = 'sd-acct1'\"" >/dev/null
H=$(rpc services/Kerberos health "")
if printf '%s' "$H" | grep -q 'CLOCK_SKEW'; then
    ok "a drifting clock is reported as a clock problem, not an authentication failure"
    printf '%s' "$H" | grep -q 'sd-acct1' && ok "and the machine is named" || bad "the finding does not say which machine"
else
    bad "clock drift is not reported" "$(printf '%s' "$H" | head -c 200)"
fi
s_ "sudo -u postgres psql -d tuxdom -c \"update computer set clock_offset_seconds = 0 where hostname = 'sd-acct1'\"" >/dev/null
H=$(rpc services/Kerberos health "")
printf '%s' "$H" | grep -q 'CLOCK_SKEW' \
    && bad "the drift is still reported after it was corrected" \
    || ok "and it stops being reported once the clock is right"

sec "Shares that are configured but doing nothing"

R=$(rpc services/FileShares health "")
printf '%s' "$R" | grep -q '"findings"' \
    && ok "the shares report their own health" || bad "no share health report" "$(printf '%s' "$R" | head -c 160)"
printf '%s' "$R" | grep -q '"summary"' \
    && ok "and summarise it in a sentence" || bad "no summary"

#  A share with no permissions grants nothing.  Made deliberately, so the check
#  is proved rather than assumed.
CID=$(rpc services/Computers list "" | python3 -c "
import json,sys
d=json.load(sys.stdin)
r=[c for c in d.get('computers',[]) if c.get('hostname')=='sd-dev1']
r.sort(key=lambda c: c.get('lastCheckin') or 0, reverse=True)
print(r[0]['computerId'] if r else '')")
s_ "true"
SID=$(rpc services/FileShares create ",\"computerId\":$CID,\"name\":\"zzhealth\",\"localPath\":\"/srv/zzhealth\"" | sed -n 's/.*"fileShareId":\([0-9]*\).*/\1/p')
if [ -n "$SID" ]; then
    R=$(rpc services/FileShares health "")
    printf '%s' "$R" | grep -q 'SHARE_NO_PERMISSIONS' \
        && ok "a share with no permissions is reported as unusable" \
        || bad "a share nobody can use is not reported" "$(printf '%s' "$R" | head -c 200)"
    printf '%s' "$R" | grep -q 'SHARE_UNUSED' \
        && ok "and a share nobody mounts is reported as doing nothing" \
        || bad "an unmounted share is not reported"
    rpc services/FileShares remove ",\"fileShareId\":$SID" >/dev/null
    R=$(rpc services/FileShares health "")
    printf '%s' "$R" | grep -q 'zzhealth' \
        && bad "the withdrawn share is still reported" \
        || ok "and both stop being reported when the share is withdrawn"
else
    bad "could not create the probe share"
fi

sec "The realm's own health still reports"

H=$(rpc services/Kerberos health "")
printf '%s' "$H" | grep -qE '"summary"' \
    && ok "the realm reports its health alongside the shares" || bad "no realm health"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "----------------------------------------------------------------------"
[ "$FAIL" -eq 0 ] && echo "  PHASE 4 COMPLETE: the misleading failures are reported plainly." \
                  || echo "  PHASE 4 INCOMPLETE: $FAIL check(s) failed."
echo "======================================================================"
[ "$FAIL" -eq 0 ]
