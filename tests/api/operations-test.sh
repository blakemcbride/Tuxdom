#!/usr/bin/env bash
#
# Operational polish: alerts, dashboard, policy simulation and explanation,
# diagnostics.
#
# Version 2 plan phase 10, sections 34, 35 and 41.  The exit criterion is that
# "Version 2 remains as understandable to operate as Version 1 despite having
# substantially more capability", which is not a thing a test can assert
# directly.  What it CAN assert is the properties that make it true:
#
#   - alerts are aggregated and actionable, never one-per-computer (section 34);
#   - an alert that is always on does not exist -- a healthy fleet produces an
#     empty list, because an alert nobody can clear trains people to ignore the
#     one next to it;
#   - simulation answers "what would change" before anything changes;
#   - explanation answers "why does this computer have this value";
#   - diagnostics check by DOING, not by reading configuration.
#
# Usage:  tests/api/operations-test.sh [base-url]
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

login_as() {
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$1\",\"password\":\"$2\"}"
}
rpc() {
    curl -sk --max-time 90 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"
}

echo "======================================================================"
echo "  Operational polish  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(login_as "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

sec "The dashboard emphasises exceptions (section 41)"

R=$(rpc "$UUID" services/Dashboard summary "")
printf '%s' "$R" | grep -q '"counts"' && ok "the dashboard returns counts" || { bad "no dashboard" "$(printf '%s' "$R" | head -c 200)"; exit 1; }
printf '%s' "$R" | grep -q '"alerts"' && ok "and the things needing attention" || bad "no alerts list"
printf '%s' "$R" | grep -q '"headline"' \
    && ok "with a headline an administrator can read in one glance" || bad "no headline"

#  Section 41's own list.
MISSING=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin).get('counts',{})
want=['usersActive','usersDisabled','computersManaged','computersHealthy','computersNeedAttention']
print(','.join(k for k in want if k not in d) or 'none')")
[ "$MISSING" = "none" ] && ok "covering users, computers, healthy and needing attention" \
                        || bad "the dashboard omits counts section 41 asks for" "$MISSING"

#  The numbers must agree with each other.  A dashboard whose own figures do not
#  add up is worse than no dashboard, because it is believed.
printf '%s' "$R" | python3 -c "
import json,sys
c=json.load(sys.stdin).get('counts',{})
sys.exit(0 if c.get('computersHealthy',0)+c.get('computersNeedAttention',0)==c.get('computersManaged',0) else 1)" \
    && ok "and the computer counts add up" || bad "the dashboard's own numbers disagree"

sec "Alerts are aggregated and actionable (section 34)"

ALERTS=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
print(len(d.get('alerts',[])))")
ok "the fleet currently produces $ALERTS alert(s)"

#  One per KIND, never one per computer.  Section 34's examples are all counts.
DUPES=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
kinds=[a['kind'] for a in d.get('alerts',[])]
print(len(kinds)-len(set(kinds)))")
[ "$DUPES" = "0" ] \
    && ok "each kind appears once -- counts, not one alert per computer" \
    || bad "$DUPES duplicate alert kinds; alerts are not aggregated"

#  Every alert must carry a number and a sentence.  "Something is wrong" is not
#  actionable, and this is the check that keeps it honest.
BADA=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
n=0
for a in d.get('alerts',[]):
    if not a.get('sentence','').strip(): n+=1
    if not isinstance(a.get('count'),int) or a['count']<1: n+=1
    if a.get('category') not in ('ATTENTION','SECURITY'): n+=1
print(n)")
[ "$BADA" = "0" ] \
    && ok "and every alert has a count, a sentence, and one of two categories" \
    || bad "$BADA alert(s) are not actionable as written"

#  The one that matters most: no alert may be permanently true of a healthy
#  fleet.  An agent that is current must not be reported as a problem.
CURRENT_AGENT=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
print(sum(1 for a in d.get('alerts',[]) if a['kind']=='AGENT_APPROACHING'))")
[ "$CURRENT_AGENT" = "0" ] \
    && ok "and an up-to-date fleet raises no agent-version alert (no permanent noise)" \
    || bad "every computer is flagged 'approaching unsupported' -- an alert nobody can clear"

sec "Policy simulation: what would change, before it changes"

R=$(rpc "$UUID" services/Policies create ",\"name\":\"ZzOpsProbe\"")
PID=$(printf '%s' "$R" | sed -n 's/.*"policyId":\([0-9]*\).*/\1/p')
[ -n "$PID" ] && ok "a policy can be created to simulate" || { bad "could not create a policy"; exit 1; }
rpc "$UUID" services/Policies setSetting ",\"policyId\":$PID,\"key\":\"screenLockMinutes\",\"value\":\"7\"" >/dev/null

R=$(rpc "$UUID" services/Policies simulate ",\"policyId\":$PID,\"targetType\":\"ALL_COMPUTERS\"")
printf '%s' "$R" | grep -q '"wouldChange"' \
    && ok "simulation reports how many computers would change" || bad "no simulation" "$(printf '%s' "$R" | head -c 200)"
printf '%s' "$R" | grep -q '"summary"' && ok "with a plain summary" || bad "no summary"

#  And it must have changed nothing.  A simulation with a side effect is not a
#  simulation.
E=$(rpc "$UUID" services/Computers list "" | python3 -c "
import json,sys
d=json.load(sys.stdin); cs=d.get('computers',[])
print(cs[0].get('computerId','') if cs else '')")
if [ -n "$E" ]; then
    V=$(rpc "$UUID" services/Policies effective ",\"computerId\":$E" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for s in d.get('settings',[]):
    if s['key']=='screenLockMinutes': print(s['value'])")
    [ "$V" != "7" ] \
        && ok "and simulating changed nothing (screen lock still $V)" \
        || bad "the simulation actually applied the policy"
fi

CHANGES=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
n=0
for c in d.get('computers',[]):
    for ch in c.get('changes',[]):
        if 'from' in ch and 'to' in ch: n+=1
print(n)")
[ "$CHANGES" -gt 0 ] \
    && ok "and it says what each value would change from and to ($CHANGES change(s))" \
    || bad "the simulation reports no before-and-after"

sec "Policy explanation: why this computer has this value"

if [ -n "$E" ]; then
    rpc "$UUID" services/Policies assign ",\"policyId\":$PID,\"targetType\":\"ALL_COMPUTERS\"" >/dev/null
    R=$(rpc "$UUID" services/Policies explain ",\"computerId\":$E,\"key\":\"screenLockMinutes\"")
    printf '%s' "$R" | grep -q '"explanation"' \
        && ok "explanation answers in a sentence" || bad "no explanation" "$(printf '%s' "$R" | head -c 200)"
    STEPS=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin); print(len(d.get('steps',[])))")
    [ "$STEPS" -ge 2 ] \
        && ok "and shows every policy that had something to say, in order ($STEPS steps)" \
        || bad "the explanation does not show the chain" "$STEPS steps"

    #  The explanation must agree with the value actually resolved.  An
    #  explanation that can disagree with the answer is worse than none.
    EV=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('value',''))")
    AV=$(rpc "$UUID" services/Policies effective ",\"computerId\":$E" | python3 -c "
import json,sys
d=json.load(sys.stdin)
for s in d.get('settings',[]):
    if s['key']=='screenLockMinutes': print(s['value'])")
    [ "$EV" = "$AV" ] \
        && ok "and the explained value matches the effective policy ($EV)" \
        || bad "the explanation disagrees with the actual value" "explained $EV, actual $AV"

    R=$(rpc "$UUID" services/Policies explain ",\"computerId\":$E,\"key\":\"notASetting\"")
    printf '%s' "$R" | grep -q '"_Success":false' \
        && ok "and a setting that does not exist is an error, not an invented answer" \
        || bad "explain invented an answer for an unknown setting"
fi

sec "Diagnostics check by doing"

R=$(rpc "$UUID" services/Diagnostics check "")
printf '%s' "$R" | grep -q '"checks"' && ok "diagnostics run" || { bad "no diagnostics" "$(printf '%s' "$R" | head -c 200)"; exit 1; }
for N in Database Schema "Policy signing"; do
    printf '%s' "$R" | grep -q "\"$N\"" && ok "  checks $N" || bad "no $N check"
done
printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
sys.exit(0 if d.get('healthy') else 1)" \
    && ok "and this server reports itself healthy" \
    || bad "a diagnostic check failed" "$(printf '%s' "$R" | python3 -c "
import json,sys
for c in json.load(sys.stdin).get('checks',[]):
    if not c['ok']: print(c['name'], '-', c['detail'])")"

sec "Clean up"
rpc "$UUID" services/Policies remove ",\"policyId\":$PID" >/dev/null
LEFT=$(rpc "$UUID" services/Policies list "" | grep -c "ZzOpsProbe" || true)
[ "$LEFT" = "0" ] && ok "probe policy removed" || bad "probe policy remains"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
