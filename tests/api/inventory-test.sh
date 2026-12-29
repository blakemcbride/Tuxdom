#!/usr/bin/env bash
#
# Inventory, search, and compliance.
#
# Version 2 plan sections 22 to 24.  Three claims carry this phase:
#
#   - inventory is collected and reported (section 22), and stays modest;
#   - search uses ORDINARY FILTERS, not a query language (section 23) -- each of
#     the plan's four example questions must be answerable;
#   - compliance names the exception AND its reason (section 24).  A status
#     without a reason is an instruction to go and look, which is the work this
#     system exists to remove, so every check here asserts the sentence as well
#     as the state.
#
# Usage:  tests/api/inventory-test.sh [base-url]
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

login_as() {
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$1\",\"password\":\"$2\"}"
}
rpc() {
    curl -sk --max-time 60 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_uuid\":\"$1\",\"_class\":\"$2\",\"_method\":\"$3\"$4}"
}

echo "======================================================================"
echo "  Inventory, search and compliance  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(login_as "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

sec "Inventory is reported"

R=$(rpc "$UUID" services/Inventory search "")
printf '%s' "$R" | grep -q '"computers"' \
    && ok "the inventory lists computers" || { bad "no inventory" "$(printf '%s' "$R" | head -c 200)"; exit 1; }

N=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin); print(len(d.get('computers',[])))")
[ "$N" -gt 0 ] && ok "$N computer(s) enrolled" || { bad "no computers; this test needs one"; exit 1; }

FIELDS=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
c=d['computers'][0]
want=['hostname','osName','kernelVersion','architecture','cpuCount','memory','storage','storageFree','agentVersion','primaryIp','lastCheckin','reachability','compliance']
print(','.join(k for k in want if k not in c) or 'ALL')")
[ "$FIELDS" = "ALL" ] && ok "every section-22 field is present in the record" \
                      || bad "inventory fields missing" "absent: $FIELDS"

#  Section 22's own warning: keep it modest.  If a future change starts
#  collecting hardware-management detail, this notices.
EXTRA=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
banned=['serialNumber','biosVersion','pciDevices','firmware','smbios','dmi']
c=d['computers'][0]
print(','.join(k for k in c if k in banned) or 'none')")
[ "$EXTRA" = "none" ] && ok "and no hardware-management detail crept in" \
                      || bad "inventory has grown beyond section 22" "$EXTRA"

sec "Search uses ordinary filters, not a query language"

#  Some assertions below need a computer that has actually REPORTED inventory.
#  A database of enrolled-but-never-heard-from computers (a test server, or a
#  fleet mid-rollout) can exercise the filter but not its thresholds, and a
#  check that silently passes on an empty set is worse than one that says why
#  it could not run.
HAVE_INV=$(rpc "$UUID" services/Inventory search "" | python3 -c "
import json,sys
d=json.load(sys.stdin)
print(sum(1 for c in d.get('computers',[]) if c.get('storageFree') and c.get('agentVersion')))")
[ "$HAVE_INV" -gt 0 ] && ok "$HAVE_INV computer(s) have reported inventory" \
                      || echo "        (no computer has reported inventory yet; threshold checks are skipped)"

#  Each of the plan's four example questions, section 23.
R=$(rpc "$UUID" services/Inventory search ",\"os\":\"Fedora\"")
printf '%s' "$R" | grep -q '"computers"' \
    && ok "\"show computers running <os>\" is a filter" || bad "the os filter failed"

if [ "$HAVE_INV" -gt 0 ]; then
    R=$(rpc "$UUID" services/Inventory search ",\"freeUnderGb\":100000")
    M=$(printf '%s' "$R" | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('computers',[])))")
    [ "$M" -gt 0 ] && ok "\"show computers with less than N GB free\" is a filter (matched $M at 100000 GB)" \
                  || bad "the free-space filter matched nothing even at an absurd threshold"

    R=$(rpc "$UUID" services/Inventory search ",\"freeUnderGb\":1")
    Z=$(printf '%s' "$R" | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('computers',[])))")
    [ "$Z" -lt "$M" ] && ok "and the threshold actually discriminates ($Z at 1 GB vs $M at 100000 GB)" \
                     || bad "the free-space filter returns the same set at any threshold"

    R=$(rpc "$UUID" services/Inventory search ",\"agentBelow\":\"99.0.0\"")
    A=$(printf '%s' "$R" | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('computers',[])))")
    [ "$A" -gt 0 ] && ok "\"show computers with outdated agents\" is a filter (all older than 99.0.0)" \
                  || bad "the agent-version filter matched nothing below 99.0.0"
fi

R=$(rpc "$UUID" services/Inventory search ",\"agentBelow\":\"0.0.1\"")
B=$(printf '%s' "$R" | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('computers',[])))")
[ "$B" = "0" ] && ok "and nothing is older than 0.0.1 -- the comparison is numeric, not alphabetical" \
              || bad "version comparison is wrong" "$B computers reported older than 0.0.1"

R=$(rpc "$UUID" services/Inventory search ",\"notSeenDays\":3650")
[ -n "$R" ] && ok "\"show computers not seen in N days\" is a filter" || bad "the not-seen filter failed"

sec "Compliance says what is wrong, not just that something is"

R=$(rpc "$UUID" services/Inventory dashboard "")
printf '%s' "$R" | grep -q '"needingAttention"' \
    && ok "the dashboard returns exceptions" || bad "no dashboard" "$(printf '%s' "$R" | head -c 200)"

for K in total online compliant byKind; do
    printf '%s' "$R" | grep -q "\"$K\"" && ok "  and reports \"$K\"" || bad "the dashboard omits $K"
done

#  Every computer needing attention must carry at least one reason.  This is
#  the check that keeps the feature honest.
BAD=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
n=0
for c in d.get('needingAttention',[]):
    if not c.get('findings'): n+=1
    for f in c.get('findings',[]):
        if not f.get('sentence','').strip(): n+=1
print(n)")
[ "$BAD" = "0" ] && ok "every exception carries a reason in words" \
                 || bad "$BAD exception(s) reported with no reason -- a status nobody can act on"

#  And the dashboard must not simply list everything.
TOTAL=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('total',0))")
NEED=$(printf '%s' "$R" | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('needingAttention',[])))")
COMP=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('compliant',0))")
[ "$((NEED+COMP))" = "$TOTAL" ] \
    && ok "the counts add up: $NEED needing attention + $COMP compliant = $TOTAL" \
    || bad "the dashboard's own numbers disagree" "$NEED + $COMP != $TOTAL"

sec "One computer in detail"

CID=$(rpc "$UUID" services/Inventory search "" | python3 -c "
import json,sys
d=json.load(sys.stdin); print(d['computers'][0]['computerId'])")
R=$(rpc "$UUID" services/Inventory detail ",\"computerId\":$CID")
printf '%s' "$R" | grep -q '"policyPackagesInstalled"' \
    && ok "the detail view says which policy-named packages are installed" \
    || bad "no package detail"
printf '%s' "$R" | grep -q '"findings"' \
    && ok "and carries the same findings the dashboard would show" || bad "no findings in the detail view"

R=$(rpc "$UUID" services/Inventory detail ",\"computerId\":999999")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a computer that does not exist is an error, not an empty record" \
    || bad "detail invented a record for a nonexistent computer"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
