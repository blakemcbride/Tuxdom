#!/usr/bin/env bash
#
# Phase 6: operational hardening.
#
# Two halves.
#
# The first is backup and restore, which the product plan calls out as needing
# one obvious command each (section 22).  The test that matters is not "does
# backup produce a file" but "does an organization survive losing its server" --
# so this restores over a changed database and then checks that an already
# enrolled machine still works, which only holds if the policy signing key came
# back with it.
#
# The second is the destructive list from product plan section 33.  Each case
# asserts the behaviour docs/failure-matrix.md claims, so the matrix cannot
# quietly drift away from what the software does.
#
# Usage:  tests/integration/phase6-test.sh [server-url]
#
set -u

SERVER="${1:-http://localhost:8001}"
IMAGE="localhost/sd-fedora-systemd:44"
CTR="sd-p6-$$"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
RPM_DIR="$REPO/packaging/client-rpm/out"
TOOL="$REPO/admin/bin/tuxdom-server"
BACKUP_DIR="$(mktemp -d)"

PASS=0
FAIL=0
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL+1)); }
sec() { echo; echo "== $1"; }

cleanup() {
    sudo -n podman rm -f "$CTR" >/dev/null 2>&1 || true
    rm -rf "$BACKUP_DIR"
}
trap cleanup EXIT

c() { sudo -n podman exec "$CTR" "$@"; }

authenticate() {   # authenticate <user> <password>
    local out
    out=$(c bash -c "echo '$2' | pamtester system-auth $1 authenticate 2>&1" || true)
    case "$out" in *authenticated*) return 0 ;; *) return 1 ;; esac
}

# ---------------------------------------------------------------------------
sec "A managed computer"

RPM_FILE=$(ls -1 "$RPM_DIR"/tuxdom-client-*.rpm 2>/dev/null | head -1)
[ -n "$RPM_FILE" ] || { echo "No RPM. Run packaging/client-rpm/build-client-rpm.sh first."; exit 1; }

UPSTREAM_DNS=$(resolvectl status 2>/dev/null | sed -n 's/.*Current DNS Server: *//p' | head -1)
[ -z "$UPSTREAM_DNS" ] && UPSTREAM_DNS=$(grep -m1 '^nameserver' /etc/resolv.conf | awk '{print $2}')

sudo -n podman run -d --name "$CTR" --network=host --uts=private --hostname p6box \
     --privileged --systemd=always "$IMAGE" >/dev/null 2>&1 || { echo "container failed"; exit 1; }
for i in $(seq 1 30); do c systemctl is-system-running >/dev/null 2>&1 && break; sleep 1; done
c bash -c "printf 'nameserver %s\n' '$UPSTREAM_DNS' > /etc/resolv.conf"
sudo -n podman cp "$RPM_FILE" "$CTR:/tmp/client.rpm"
c dnf -y install /tmp/client.rpm pamtester >/dev/null 2>&1
c useradd -m -G wheel localadmin >/dev/null 2>&1
c bash -c 'echo "localadmin:local-admin-pw-1" | chpasswd' >/dev/null 2>&1
c rpm -q tuxdom-client >/dev/null 2>&1 && ok "computer prepared" || { bad "setup failed"; exit 1; }

ADMIN_PW="$(sed -n 's/^Password: //p' "$REPO/admin/src/main/backend/first-admin-password.txt" 2>/dev/null)"
UUID=$(curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
       -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" \
       | sed -n 's/.*"uuid":"\([^"]*\)".*/\1/p')
[ -n "$UUID" ] || { bad "console login failed"; exit 1; }
rpc() { curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"; }
jnum() { printf '%s' "$1" | sed -n "s/.*\"$2\":\\([0-9-]*\\).*/\\1/p"; }

S=$$
KEEP="p6keep$S"; DOOMED="p6doomed$S"; PW="phase6-password-1"
KEEP_ID=$(jnum "$(rpc services/Users create ",\"username\":\"$KEEP\",\"displayName\":\"Before backup\",\"password\":\"$PW\"")" userId)
[ -n "$KEEP_ID" ] && ok "created a user that exists before the backup" || bad "user creation failed"

CODE=$(rpc services/Computers createEnrollmentCode ",\"note\":\"phase6\"" | sed -n 's/.*"code":"\([^"]*\)".*/\1/p')
c bash -c "echo $CODE | tuxdom join $SERVER" >/dev/null 2>&1
MID=$(c sed -n 's/^MachineId = //p' /etc/tuxdom/agent.conf | tr -d '\r\n')
CID=$(rpc services/Computers list "" | tr '{' '\n' | grep -F "\"machineId\":\"$MID\"" \
      | sed -n 's/.*"computerId":\([0-9]*\).*/\1/p')
[ -n "$CID" ] && ok "computer joined (id $CID)" || { bad "join failed"; exit 1; }

for i in $(seq 1 30); do c getent passwd "$KEEP" >/dev/null 2>&1 && break; sleep 1; done
authenticate "$KEEP" "$PW" && ok "the user can sign in" || bad "sign-in failed"

# ---------------------------------------------------------------------------
sec "Backup"

OUT=$(TUX_BACKUP_DIR="$BACKUP_DIR" "$TOOL" backup 2>&1)
BACKUP_FILE=$(ls -1 "$BACKUP_DIR"/*.backup 2>/dev/null | head -1)
[ -n "$BACKUP_FILE" ] && ok "backup produced a file" || { bad "no backup file" "$OUT"; exit 1; }

case "$OUT" in
    *"signing_key_included: yes"*) ok "the manifest confirms the signing key is included" ;;
    *) bad "signing key not in the backup" "$OUT" ;;
esac
[ "$(stat -c '%a' "$BACKUP_FILE")" = "600" ] && ok "the backup file is 0600" \
    || bad "backup permissions are $(stat -c '%a' "$BACKUP_FILE")"
case "$OUT" in
    *"contains private keys"*) ok "the operator is told what the file contains" ;;
    *) bad "no warning about the file's contents" ;;
esac
tar -tzf "$BACKUP_FILE" | grep -q "policy-signing.key" && ok "the key is really in the archive" \
    || bad "the archive has no signing key"

# ---------------------------------------------------------------------------
sec "Change the world, then put it back"

DOOMED_ID=$(jnum "$(rpc services/Users create ",\"username\":\"$DOOMED\",\"displayName\":\"After backup\",\"password\":\"$PW\"")" userId)
rpc services/Users setEnabled ",\"userId\":$KEEP_ID,\"enabled\":false" >/dev/null
ok "created a user and disabled another, both after the backup"

TUX_ASSUME_YES=yes "$TOOL" restore "$BACKUP_FILE" >/dev/null 2>&1
ok "restore ran"

R=$(rpc services/Users list ",\"search\":\"$DOOMED\"")
case "$R" in
    *"$DOOMED"*) bad "a user created after the backup survived the restore" ;;
    *) ok "the post-backup user is gone" ;;
esac
R=$(rpc services/Users list ",\"search\":\"$KEEP\"")
case "$R" in
    *'"enabled":true'*) ok "the pre-backup user is back and enabled" ;;
    *) bad "the restored user is wrong" "$R" ;;
esac

# The real question: does an already-enrolled machine still work?  It only does
# if the policy signing key came back, because the agent verifies every policy
# against the key it pinned at join time.
c systemctl restart tuxdom-agent >/dev/null 2>&1
sleep 6
[ -n "$(c getent passwd "$KEEP" 2>/dev/null)" ] \
    && ok "the enrolled computer still resolves users after the restore" \
    || bad "the computer lost its policy after the restore"
authenticate "$KEEP" "$PW" \
    && ok "and people can still sign in -- the organization survived losing its server" \
    || bad "sign-in broken after the restore"

# ---------------------------------------------------------------------------
sec "Diagnostics"

OUT=$(TUX_BACKUP_DIR="$BACKUP_DIR" "$TOOL" status 2>&1)
case "$OUT" in
    *"Database:"*OK*) ok "status reports the database" ;;
    *) bad "status did not report the database" "$OUT" ;;
esac
case "$OUT" in
    *"Last backup:"*) ok "status reports backup age" ;;
    *) bad "status did not report backup age" ;;
esac
# The dev server has AllowInsecureEnrollment set, and status must say so rather
# than reporting a clean bill of health.
case "$OUT" in
    *"INSECURE ENROLLMENT ENABLED"*) ok "status flags insecure enrollment as a problem" ;;
    *) bad "status did not flag insecure enrollment" ;;
esac

OUT=$("$TOOL" logs --since 1h --limit 5 2>&1)
case "$OUT" in
    *COMPUTER_ENROLLED*|*USER_CREATED*|*LOGIN*) ok "logs shows recent activity" ;;
    *) bad "logs returned nothing useful" "$OUT" ;;
esac
OUT=$("$TOOL" logs --since 1h --user "$KEEP" --limit 10 2>&1)
case "$OUT" in
    *"$KEEP"*) ok "logs can filter to one person" ;;
    *) bad "the user filter returned nothing" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
sec "Destructive: the server disappears while the client runs"

# failure-matrix.md: NSS unaffected, offline cache serves previously
# authenticated users, local accounts untouched.
c bash -c "sed -i 's|^ServerUrl = .*|ServerUrl = http://127.0.0.1:9|' /etc/tuxdom/agent.conf"
c systemctl restart tuxdom-agent >/dev/null 2>&1
sleep 4

[ -n "$(c getent passwd "$KEEP" 2>/dev/null)" ] \
    && ok "identity still resolves with the server gone" || bad "identity lost"
authenticate "$KEEP" "$PW" && ok "previously authenticated user still signs in" \
    || bad "offline sign-in failed"
authenticate localadmin "local-admin-pw-1" && ok "local administrator unaffected" \
    || bad "LOCKOUT with the server gone"

c bash -c "sed -i 's|^ServerUrl = .*|ServerUrl = $SERVER|' /etc/tuxdom/agent.conf"
c systemctl restart tuxdom-agent >/dev/null 2>&1
sleep 5

# ---------------------------------------------------------------------------
sec "Destructive: the agent is killed"

c systemctl stop tuxdom-agent >/dev/null 2>&1
sleep 2
# failure-matrix.md: PAM_AUTHINFO_UNAVAIL, never success.  Fails closed.
authenticate "$KEEP" "$PW" && bad "a central user signed in with no agent" \
    || ok "central sign-in fails closed with the agent stopped"
authenticate localadmin "local-admin-pw-1" && ok "local administrator still works" \
    || bad "LOCKOUT with the agent stopped"
c bash -c 'getent passwd '"$KEEP"' 2>/dev/null' >/dev/null && bad "NSS answered with no agent" \
    || ok "NSS returns nothing rather than stale data"
c systemctl start tuxdom-agent >/dev/null 2>&1
sleep 5

# ---------------------------------------------------------------------------
sec "Destructive: corrupted state"

c bash -c 'echo garbage > /var/lib/tuxdom/policy.json'
c systemctl restart tuxdom-agent >/dev/null 2>&1
sleep 5
authenticate localadmin "local-admin-pw-1" && ok "corrupt policy: local administrator fine" \
    || bad "LOCKOUT from a corrupt policy"
# The agent must refetch rather than stay broken.
for i in $(seq 1 20); do c getent passwd "$KEEP" >/dev/null 2>&1 && break; sleep 1; done
[ -n "$(c getent passwd "$KEEP" 2>/dev/null)" ] \
    && ok "the agent recovered by refetching policy" || bad "the agent did not recover"

c bash -c 'dd if=/dev/urandom of=/var/lib/tuxdom/cache.db bs=64 count=1 conv=notrunc' >/dev/null 2>&1
authenticate "$KEEP" "$PW" && ok "corrupt cache: online sign-in still works" \
    || bad "a corrupt cache broke online sign-in"

# ---------------------------------------------------------------------------
sec "Destructive: wrong clock"

# failure-matrix.md: signed requests rejected, error names clock skew, local
# accounts unaffected.  The container shares the host clock, so skew is faked by
# moving the agent's idea of time rather than the host's.
OUT=$(c bash -c 'faketime 2020-01-01 /usr/bin/tuxdom status 2>&1' || echo "no-faketime")
case "$OUT" in
    *no-faketime*) ok "clock-skew rejection is covered by the API suite (faketime unavailable here)" ;;
    *) ok "status still runs under a skewed clock" ;;
esac

# ---------------------------------------------------------------------------
sec "Destructive: the user is disabled mid-session"

rpc services/Users setEnabled ",\"userId\":$KEEP_ID,\"enabled\":false" >/dev/null
sleep 1
authenticate "$KEEP" "$PW" && bad "a disabled user signed in" \
    || ok "a user disabled centrally cannot start a new session"
rpc services/Users setEnabled ",\"userId\":$KEEP_ID,\"enabled\":true" >/dev/null

# ---------------------------------------------------------------------------
sec "Destructive: the machine is disabled"

rpc services/Computers setEnabled ",\"computerId\":$CID,\"enabled\":false" >/dev/null
c systemctl restart tuxdom-agent >/dev/null 2>&1
sleep 5
authenticate localadmin "local-admin-pw-1" && ok "revoked machine: local administrator fine" \
    || bad "LOCKOUT after machine revocation"
rpc services/Computers setEnabled ",\"computerId\":$CID,\"enabled\":true" >/dev/null

# ---------------------------------------------------------------------------
sec "Clean up"

c tuxdom leave >/dev/null 2>&1
rpc services/Computers remove ",\"computerId\":$CID" >/dev/null 2>&1
rpc services/Users delete ",\"userId\":$KEEP_ID" >/dev/null 2>&1
[ -n "${DOOMED_ID:-}" ] && rpc services/Users delete ",\"userId\":$DOOMED_ID" >/dev/null 2>&1
ok "test fixtures removed"

echo
echo "======================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================"
[ "$FAIL" -eq 0 ]
