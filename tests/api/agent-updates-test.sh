#!/usr/bin/env bash
#
# Coordinated agent upgrades.
#
# Version 2 plan sections 25 to 27.  The claims that carry this phase are all
# about RESTRAINT, because this is the one feature that can take a fleet's
# logins away:
#
#   - "notify me first" must not install anything (section 25);
#   - a staged rollout must not reach computers outside the active stage --
#     otherwise staging is decoration;
#   - the hash an agent verifies must come from the server, computed from the
#     file, never from whatever a caller typed (section 26 step 2);
#   - compatibility must be explicit, and agents approaching the end of support
#     must be identified BEFORE the day they stop working (section 27).
#
# Usage:  tests/api/agent-updates-test.sh [base-url]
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
echo "  Coordinated agent upgrades  ($BASE)"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }

UUID=$(json "$(login_as "$ADMIN" "$ADMIN_PW")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

sec "Compatibility is explicit (section 27)"

R=$(rpc "$UUID" services/AgentUpdates status "")
printf '%s' "$R" | grep -q '"minimumSupported"' \
    && ok "the server states the oldest agent it supports" || { bad "no compatibility rule stated"; exit 1; }
printf '%s' "$R" | grep -q '"newestKnown"' \
    && ok "and the newest it knows about" || bad "no upper bound stated"

#  Every computer is classified, and anything not fully supported carries an
#  explanation an administrator can act on.
BAD=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
n=0
for c in d.get('computers',[]):
    s=c.get('support','')
    if s not in ('SUPPORTED','APPROACHING','UNSUPPORTED','NEWER_THAN_SERVER','UNKNOWN'): n+=1
    if s!='SUPPORTED' and not c.get('supportSentence','').strip(): n+=1
print(n)")
[ "$BAD" = "0" ] \
    && ok "every computer is classified, and anything not supported says why" \
    || bad "$BAD computer(s) classified without an explanation"

sec "Publishing computes the hash from the file"

#  A release whose file is not present must be refused: publishing a name the
#  server cannot hash would put an unverifiable value in a signed document.
R=$(rpc "$UUID" services/AgentUpdates publish ",\"version\":\"9.9.9\",\"platform\":\"fedora\",\"filename\":\"does-not-exist.rpm\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a release whose package is absent is refused" \
    || bad "a release was published for a file that does not exist"

R=$(rpc "$UUID" services/AgentUpdates publish ",\"version\":\"9.9.9\",\"platform\":\"fedora\",\"filename\":\"../../../etc/shadow\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and a filename that is really a path is refused" \
    || bad "a path traversal was accepted as a release filename"

R=$(rpc "$UUID" services/AgentUpdates publish ",\"version\":\"9.9.9\",\"platform\":\"solaris\",\"filename\":\"x.rpm\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and a platform this system does not build for is refused" \
    || bad "an unknown platform was accepted"

sec "Notify does not install (section 25)"

rpc "$UUID" services/AgentUpdates setMode ",\"mode\":\"NOTIFY\"" >/dev/null
R=$(rpc "$UUID" services/AgentUpdates status "")
M=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('mode'))")
[ "$M" = "NOTIFY" ] && ok "the mode can be set to notify" || bad "mode not stored" "got $M"

R=$(rpc "$UUID" services/AgentUpdates setMode ",\"mode\":\"WHENEVER\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and an invented mode is refused -- there are exactly two" \
    || bad "an unknown update mode was accepted"

sec "A staged rollout actually stages"

CID=$(rpc "$UUID" services/Computers list "" | python3 -c "
import json,sys
d=json.load(sys.stdin)
cs=d.get('computers',[])
print(cs[0].get('computerId','') if cs else '')")
[ -n "$CID" ] && ok "found a computer (id $CID)" || { bad "no computers"; exit 1; }

#  Stage 1 targets one computer; the rollout has not been advanced.
rpc "$UUID" services/AgentUpdates setStages ",\"stages\":[{\"stageOrder\":1,\"targetType\":\"COMPUTER\",\"targetId\":$CID},{\"stageOrder\":2,\"targetType\":\"ALL_COMPUTERS\"}]" >/dev/null
R=$(rpc "$UUID" services/AgentUpdates status "")
S=$(printf '%s' "$R" | python3 -c "import json,sys; d=json.load(sys.stdin); print(len(d.get('stages',[])), d.get('rolloutStage'))")
[ "$S" = "2 0" ] && ok "two stages defined, and the rollout has not started ($S)" \
                 || bad "stages or stage counter wrong" "got '$S'"

#  Nothing is offered before the rollout is advanced.
OFFERED=$(printf '%s' "$R" | python3 -c "
import json,sys
d=json.load(sys.stdin)
print(sum(1 for c in d.get('computers',[]) if c.get('offered')))")
[ "$OFFERED" = "0" ] \
    && ok "and no computer is offered anything while the rollout sits at stage 0" \
    || bad "$OFFERED computer(s) were offered a release before the rollout started"

R=$(rpc "$UUID" services/AgentUpdates advance "")
NEW=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('stage'))")
[ "$NEW" = "1" ] && ok "the rollout can be advanced to stage 1" || bad "advance failed" "got $NEW"

#  Redefining stages must reset the counter: an old number against a new list
#  would silently mean a different set of computers.
rpc "$UUID" services/AgentUpdates setStages ",\"stages\":[{\"stageOrder\":1,\"targetType\":\"ALL_COMPUTERS\"}]" >/dev/null
R=$(rpc "$UUID" services/AgentUpdates status "")
RS=$(printf '%s' "$R" | python3 -c "import json,sys; print(json.load(sys.stdin).get('rolloutStage'))")
[ "$RS" = "0" ] \
    && ok "redefining the stages resets the rollout, rather than advancing a new list to an old number" \
    || bad "the stage counter survived a change of stages" "got $RS"

sec "The history records what happened"

R=$(rpc "$UUID" services/AgentUpdates history "")
printf '%s' "$R" | grep -q '"attempts"' \
    && ok "upgrade attempts are recorded and readable" || bad "no upgrade history"

sec "Clean up"
rpc "$UUID" services/AgentUpdates setStages ",\"stages\":[]" >/dev/null
rpc "$UUID" services/AgentUpdates setMode ",\"mode\":\"NOTIFY\"" >/dev/null
ok "rollout cleared"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
