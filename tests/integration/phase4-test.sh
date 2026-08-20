#!/usr/bin/env bash
#
# Phase 4 exit criterion, from IMPLEMENTATION-PLAN.md section 16:
#
#   A previously authenticated laptop user logs in while completely disconnected
#   from the network; reconnecting after a central disable revokes access.
#
# "Disconnected" is simulated by pointing the agent at an address nothing
# answers on, then restarting it.  That is the honest shape of the failure --
# TCP connections refused, every server call failing -- and unlike a firewall
# rule it touches nothing outside the container, which matters because
# --network=host means the container shares the host's network namespace.
#
# Usage:  tests/integration/phase4-test.sh [server-url]
#
set -u

SERVER="${1:-http://localhost:8001}"
IMAGE="localhost/sd-fedora-systemd:44"
CTR="sd-p4-$$"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
RPM_DIR="$REPO/packaging/client-rpm/out"

# Port 9 is discard: nothing listens, so every call fails fast rather than
# hanging until a timeout and making the test look slow instead of offline.
DEAD_SERVER="http://127.0.0.1:9"

PASS=0
FAIL=0
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL+1)); }
sec() { echo; echo "== $1"; }

cleanup() { sudo -n podman rm -f "$CTR" >/dev/null 2>&1 || true; }
trap cleanup EXIT

c() { sudo -n podman exec "$CTR" "$@"; }

# Take the machine offline / bring it back, by rewriting the server URL the
# agent uses and restarting it.
go_offline() {
    c bash -c "sed -i 's|^ServerUrl = .*|ServerUrl = $DEAD_SERVER|' /etc/tuxdom/agent.conf"
    c systemctl restart tuxdom-agent >/dev/null 2>&1
    sleep 3
}
go_online() {
    c bash -c "sed -i 's|^ServerUrl = .*|ServerUrl = $SERVER|' /etc/tuxdom/agent.conf"
    c systemctl restart tuxdom-agent >/dev/null 2>&1
    sleep 5
}

authenticate() {   # authenticate <user> <password>  -> 0 if signed in
    local out
    out=$(c bash -c "echo '$2' | pamtester system-auth $1 authenticate 2>&1" || true)
    case "$out" in
        *authenticated*) return 0 ;;
        *) return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
sec "A laptop"

RPM_FILE=$(ls -1 "$RPM_DIR"/tuxdom-client-*.rpm 2>/dev/null | head -1)
[ -n "$RPM_FILE" ] || { echo "No RPM. Run packaging/client-rpm/build-client-rpm.sh first."; exit 1; }

UPSTREAM_DNS=$(resolvectl status 2>/dev/null | sed -n 's/.*Current DNS Server: *//p' | head -1)
[ -z "$UPSTREAM_DNS" ] && UPSTREAM_DNS=$(grep -m1 '^nameserver' /etc/resolv.conf | awk '{print $2}')

sudo -n podman run -d --name "$CTR" --network=host --uts=private --hostname laptop \
     --privileged --systemd=always "$IMAGE" >/dev/null 2>&1 \
  || { echo "could not start the container"; exit 1; }
for i in $(seq 1 30); do
    c systemctl is-system-running >/dev/null 2>&1 && break
    sleep 1
done
c bash -c "printf 'nameserver %s\n' '$UPSTREAM_DNS' > /etc/resolv.conf"
sudo -n podman cp "$RPM_FILE" "$CTR:/tmp/client.rpm"
c dnf -y install /tmp/client.rpm pamtester >/dev/null 2>&1
c useradd -m -G wheel localadmin >/dev/null 2>&1
c bash -c 'echo "localadmin:local-admin-pw-1" | chpasswd' >/dev/null 2>&1
c rpm -q tuxdom-client >/dev/null 2>&1 && ok "laptop prepared" || { bad "setup failed"; exit 1; }

# ---------------------------------------------------------------------------
sec "Two people, one of whom never signs in here"

ADMIN_PW="$(sed -n 's/^Password: //p' "$REPO/admin/src/main/backend/first-admin-password.txt" 2>/dev/null)"
UUID=$(curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
       -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" \
       | sed -n 's/.*"uuid":"\([^"]*\)".*/\1/p')
[ -n "$UUID" ] || { bad "could not sign in to the console"; exit 1; }

rpc() { curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"; }
jnum() { printf '%s' "$1" | sed -n "s/.*\"$2\":\\([0-9-]*\\).*/\\1/p"; }

S=$$
TRAVELLER="p4trav$S"; STAYHOME="p4stay$S"
PW="phase4-password-1"

TRAV_ID=$(jnum "$(rpc services/Users create ",\"username\":\"$TRAVELLER\",\"displayName\":\"Traveller\",\"password\":\"$PW\"")" userId)
STAY_ID=$(jnum "$(rpc services/Users create ",\"username\":\"$STAYHOME\",\"displayName\":\"Never Here\",\"password\":\"$PW\"")" userId)
[ -n "$TRAV_ID" ] && [ -n "$STAY_ID" ] && ok "created two people" || bad "could not create people"

CODE=$(rpc services/Computers createEnrollmentCode ",\"note\":\"phase4\"" | sed -n 's/.*"code":"\([^"]*\)".*/\1/p')
c bash -c "echo $CODE | tuxdom join $SERVER" >/dev/null 2>&1
MID=$(c sed -n 's/^MachineId = //p' /etc/tuxdom/agent.conf | tr -d '\r\n')
[ -n "$MID" ] && ok "laptop joined" || { bad "join failed"; exit 1; }

CID=$(rpc services/Computers list "" | tr '{' '\n' | grep -F "\"machineId\":\"$MID\"" \
      | sed -n 's/.*"computerId":\([0-9]*\).*/\1/p')
[ -n "$CID" ] && ok "laptop appears in the console (id $CID)" || bad "not in console"

# ---------------------------------------------------------------------------
sec "While connected"

for i in $(seq 1 30); do
    c getent passwd "$TRAVELLER" >/dev/null 2>&1 && break
    sleep 1
done

authenticate "$TRAVELLER" "$PW" && ok "the traveller signs in online" \
    || bad "the traveller cannot sign in online"

# The stay-at-home user is authorized here but deliberately never authenticates,
# so nothing is ever cached for them.
c getent passwd "$STAYHOME" >/dev/null 2>&1 \
    && ok "the second person resolves here but has not signed in" \
    || bad "the second person does not resolve"

R=$(rpc services/Computers get ",\"computerId\":$CID")
case "$R" in
    *'"hasCachedCredentials":true'*) ok "the console shows this machine holds cached credentials" ;;
    *) bad "console does not report cached credentials" "$(printf '%s' "$R" | head -c 200)" ;;
esac

# ---------------------------------------------------------------------------
sec "Disconnected"

go_offline
ok "the laptop can no longer reach the server"

# Nothing central should work now, which is what makes the next check meaningful.
c bash -c "curl -s --max-time 2 $DEAD_SERVER >/dev/null 2>&1" \
    && bad "the dead address answered" || ok "confirmed: no server on the other end"

# THE exit criterion.
authenticate "$TRAVELLER" "$PW" \
    && ok "the traveller signs in with no network at all" \
    || bad "offline sign-in failed for a previously authenticated user"

# Identity still resolves, because NSS is answered from the cached policy and
# never touches the network by design.
[ -n "$(c getent passwd "$TRAVELLER" 2>/dev/null)" ] \
    && ok "identity still resolves offline" || bad "identity lost offline"

# Someone who never signed in here has nothing cached and must not get in.
authenticate "$STAYHOME" "$PW" \
    && bad "a user who never signed in here got in offline" \
    || ok "a user with no cached credential is refused offline"

# A wrong password must not be accepted just because we are offline.
authenticate "$TRAVELLER" "definitely-not-the-password" \
    && bad "a wrong password was accepted offline" \
    || ok "a wrong password is still refused offline"

# The recovery path has to work when nothing else does -- this is the state the
# emergency local account exists for.
OUT=$(c bash -c "echo 'local-admin-pw-1' | pamtester system-auth localadmin authenticate 2>&1" || true)
case "$OUT" in
    *authenticated*) ok "the local administrator can sign in while disconnected" ;;
    *) bad "LOCKOUT while disconnected" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
sec "Reconnecting after a central disable"

rpc services/Users setEnabled ",\"userId\":$TRAV_ID,\"enabled\":false" >/dev/null
ok "the traveller is disabled centrally while the laptop is away"

# Still offline: the laptop has not heard, so the cached credential still works.
# This is the accepted, bounded window the threat model names rather than hides.
authenticate "$TRAVELLER" "$PW" \
    && ok "still works offline -- the laptop has not heard yet (documented gap)" \
    || bad "unexpectedly refused before reconnecting"

go_online
for i in $(seq 1 30); do
    c getent passwd "$TRAVELLER" >/dev/null 2>&1 || break
    sleep 1
done

authenticate "$TRAVELLER" "$PW" \
    && bad "a disabled user still signed in after reconnecting" \
    || ok "reconnecting revokes access"

# And the cached credential must be gone, not merely bypassed -- otherwise
# going offline again would resurrect it.
go_offline
authenticate "$TRAVELLER" "$PW" \
    && bad "going offline again resurrected the disabled user" \
    || ok "the cached credential was purged, not just overridden"

go_online
rpc services/Users setEnabled ",\"userId\":$TRAV_ID,\"enabled\":true" >/dev/null

# ---------------------------------------------------------------------------
sec "The cache on disk"

c test -f /var/lib/tuxdom/cache.db && ok "cache file exists" || bad "no cache file"
PERM=$(c stat -c '%a' /var/lib/tuxdom/cache.db 2>/dev/null)
[ "$PERM" = "600" ] && ok "cache file is 0600" || bad "cache file permissions are $PERM"

# It must not be readable as text.  A 0600 plaintext file would pass every
# behavioural check above.
c bash -c "grep -q '$TRAVELLER' /var/lib/tuxdom/cache.db 2>/dev/null" \
    && bad "the username is legible in the cache file" \
    || ok "the cache is not readable as plaintext"
c bash -c "grep -q 'argon2' /var/lib/tuxdom/cache.db 2>/dev/null" \
    && bad "the verifier is legible in the cache file" \
    || ok "the verifier is not legible either"

# ---------------------------------------------------------------------------
sec "Leaving destroys the cache"

c tuxdom leave >/dev/null 2>&1
c test -f /var/lib/tuxdom/cache.db \
    && bad "cache left behind after leave" || ok "leave removed the cache"
c test -f /var/lib/tuxdom/machine.key \
    && bad "machine key left behind" || ok "leave removed the machine key"

OUT=$(c bash -c "echo 'local-admin-pw-1' | pamtester system-auth localadmin authenticate 2>&1" || true)
case "$OUT" in
    *authenticated*) ok "local administrator still fine after leaving" ;;
    *) bad "LOCKOUT after leaving" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
sec "Clean up"

rpc services/Computers remove ",\"computerId\":$CID" >/dev/null 2>&1
rpc services/Users delete ",\"userId\":$TRAV_ID" >/dev/null 2>&1
rpc services/Users delete ",\"userId\":$STAY_ID" >/dev/null 2>&1
ok "test fixtures removed"

echo
echo "======================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================"
[ "$FAIL" -eq 0 ]
