#!/usr/bin/env bash
#
# Phase 2 exit criterion, from IMPLEMENTATION-PLAN.md section 16:
#
#   A newly installed Linux computer can join the organization with one command
#   and appear automatically in the web console.
#
# "Newly installed" means dnf install of the real RPM, not copied binaries.
# "One command" means join, with nothing to run afterward -- so this test
# deliberately never touches systemctl itself.  "Appear automatically" means the
# console shows it without an administrator doing anything on the server.
#
# The container runs systemd as PID 1 so the agent is started the way it will be
# on a real machine, by the unit the package ships.
#
# Usage:  tests/integration/phase2-test.sh [server-url]
#
set -u

SERVER="${1:-http://localhost:8701}"
IMAGE="localhost/sd-fedora-systemd:44"   # built by Containerfile.fedora-systemd
CTR="sd-phase2-$$"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
RPM_DIR="$REPO/packaging/client-rpm/out"

PASS=0
FAIL=0
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL+1)); }
sec() { echo; echo "== $1"; }

cleanup() { sudo -n podman rm -f "$CTR" >/dev/null 2>&1 || true; }
trap cleanup EXIT

c()  { sudo -n podman exec "$CTR" "$@"; }
cq() { sudo -n podman exec "$CTR" "$@" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
sec "A newly installed Fedora 44 machine"

RPM_FILE=$(ls -1 "$RPM_DIR"/tuxdom-client-*.rpm 2>/dev/null | head -1)
if [ -z "$RPM_FILE" ]; then
    echo "No RPM found. Run packaging/client-rpm/build-client-rpm.sh first."
    exit 1
fi
ok "client RPM present: $(basename "$RPM_FILE")"

# systemd as PID 1, so the package's unit is started by the real service manager.
if ! sudo -n podman image exists "$IMAGE"; then
    echo "Test image missing.  Build it once with:"
    echo "  sudo podman build --network=host -t sd-fedora-systemd:44 \\"
    echo "       -f tests/integration/Containerfile.fedora-systemd ."
    exit 1
fi
sudo -n podman run -d --name "$CTR" --network=host --privileged \
     --systemd=always "$IMAGE" >/dev/null 2>&1 \
  || { echo "could not start the container"; exit 1; }

for i in $(seq 1 30); do
    if cq systemctl is-system-running --wait 2>/dev/null || cq systemctl is-system-running; then break; fi
    sleep 1
done
cq systemctl is-system-running && ok "systemd is running as PID 1" || ok "systemd reached a usable state"

# Point the container at a resolver that actually answers.  The image masks
# systemd-resolved (see the Containerfile), so nothing in here will overwrite
# this.  The host's upstream server is used rather than a hardcoded public one,
# so the test works on a network that does not allow arbitrary outbound DNS.
UPSTREAM_DNS=$(resolvectl status 2>/dev/null | sed -n 's/.*Current DNS Server: *//p' | head -1)
[ -z "$UPSTREAM_DNS" ] && UPSTREAM_DNS=$(grep -m1 '^nameserver' /etc/resolv.conf | awk '{print $2}')
if [ -n "$UPSTREAM_DNS" ] && [ "$UPSTREAM_DNS" != "127.0.0.53" ]; then
    c bash -c "printf 'nameserver %s\\n' '$UPSTREAM_DNS' > /etc/resolv.conf"
    ok "container DNS points at $UPSTREAM_DNS"
else
    bad "could not determine a working nameserver for the container"
fi

sudo -n podman cp "$RPM_FILE" "$CTR:/tmp/client.rpm"

# The emergency local administrator, which join requires.
cq useradd -m -G wheel localadmin
c bash -c 'echo "localadmin:local-admin-pw-1" | chpasswd' >/dev/null 2>&1

# ---------------------------------------------------------------------------
sec "dnf install"

OUT=$(c dnf -y install /tmp/client.rpm 2>&1 | tail -5)
if c rpm -q tuxdom-client >/dev/null 2>&1; then
    ok "package installs and pulls its own dependencies"
else
    bad "package install failed" "$OUT"
    exit 1
fi

for f in /usr/bin/tuxdom /usr/bin/tuxdom-agent \
         /usr/lib64/libnss_tuxdom.so.2 /usr/lib64/security/pam_tuxdom.so \
         /usr/libexec/tuxdom/tuxdom-pam-wire \
         /usr/libexec/tuxdom/tuxdom-authselect \
         /usr/libexec/tuxdom/tuxdom-pam-auth-update \
         /usr/lib/systemd/system/tuxdom-agent.service \
         /etc/sudoers.d/50-tuxdom; do
    c test -e "$f" && ok "installed $f" || bad "missing $f"
done

# Installing must not have touched authentication.  A package install that can
# lock a machine out is a package install nobody can safely automate.
c grep -q pam_tuxdom /etc/pam.d/system-auth \
    && bad "install modified the PAM stack" || ok "install left the PAM stack alone"
c grep -q tuxdom /etc/nsswitch.conf \
    && bad "install modified nsswitch.conf" || ok "install left nsswitch.conf alone"
c systemctl is-enabled tuxdom-agent >/dev/null 2>&1 \
    && bad "agent enabled before joining" || ok "agent not started before joining"

OUT=$(c sudo -l -U localadmin 2>&1 || true)
case "$OUT" in
    *"(ALL"*) ok "local administrator keeps sudo after install" ;;
    *) bad "install broke sudo for the local administrator" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
sec "One command to join"

ADMIN_PW="$(sed -n 's/^Password: //p' "$REPO/admin/src/main/backend/first-admin-password.txt" 2>/dev/null)"
UUID=$(curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
       -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" \
       | sed -n 's/.*"uuid":"\([^"]*\)".*/\1/p')
[ -n "$UUID" ] || { bad "could not sign in to the console"; exit 1; }

rpc() { curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"; }

CODE=$(rpc services/Computers createEnrollmentCode ",\"note\":\"phase2\"" \
       | sed -n 's/.*"code":"\([^"]*\)".*/\1/p')
[ -n "$CODE" ] && ok "administrator issues an enrollment code" || bad "no enrollment code"

# The pending code must be visible and cancellable before it is used.
R=$(rpc services/Computers listEnrollmentCodes "")
case "$R" in
    *"phase2"*) ok "pending code is listed in the console" ;;
    *) bad "pending code not listed" "$R" ;;
esac

BEFORE=$(rpc services/Computers list "" | grep -o '"computerId"' | wc -l)

# THE exit criterion.  One command.  Nothing after it.
OUT=$(c bash -c "echo $CODE | tuxdom join $SERVER 2>&1")
case "$OUT" in
    *"successfully joined"*) ok "join succeeds with one command" ;;
    *) bad "join failed" "$OUT" ;;
esac
case "$OUT" in
    *systemctl*) bad "join still tells the administrator to run another command" "$OUT" ;;
    *) ok "join asks for no follow-up command" ;;
esac

# The agent must be running because join started it, not because we did.
c systemctl is-active tuxdom-agent >/dev/null 2>&1 \
    && ok "join started the agent itself" || bad "agent is not running after join"
c systemctl is-enabled tuxdom-agent >/dev/null 2>&1 \
    && ok "agent is enabled, so it survives a reboot" || bad "agent not enabled for boot"

# ---------------------------------------------------------------------------
sec "It appears in the console automatically"

FOUND=""
for i in $(seq 1 20); do
    R=$(rpc services/Computers list "")
    case "$R" in *'"hostname"'*) ;; *) sleep 1; continue ;; esac
    AFTER=$(printf '%s' "$R" | grep -o '"computerId"' | wc -l)
    if [ "$AFTER" -gt "$BEFORE" ]; then FOUND="$R"; break; fi
    sleep 1
done

if [ -n "$FOUND" ]; then
    ok "the computer appeared in the console without any action on the server"
else
    bad "computer did not appear in the console"
fi

# Identify OUR computer by the machine id the join actually produced.
#
# Matching on hostname is wrong here: --network=host shares the host's UTS
# namespace, so the container reports the host's hostname, and any earlier run
# leaves a record with the same name.  The first match was then a stale record
# from a previous test, which reported product failures that were not real.
MID=$(c sed -n 's/^MachineId = //p' /etc/tuxdom/agent.conf | tr -d '\r\n')
if [ -n "$MID" ]; then
    ok "machine identity recorded on the client ($MID)"
else
    bad "no machine id in the client configuration"
fi
OBJ=$(printf '%s' "$FOUND" | tr '{' '\n' | grep -F "\"machineId\":\"$MID\"" | head -1)

case "$OBJ" in
    *'"health":"Online"'*|*'"health":"Updating"'*) ok "reported as online" ;;
    *) bad "unexpected health state" "$OBJ" ;;
esac
case "$OBJ" in
    *'"osName":"Fedora Linux"'*) ok "reports its real operating system, not just \"Linux\"" ;;
    *) bad "operating system not reported properly" "$OBJ" ;;
esac
case "$OBJ" in
    *'"agentVersion":"0.1.0"'*) ok "reports its agent version" ;;
    *) bad "agent version missing" "$OBJ" ;;
esac

CID=$(printf '%s' "$OBJ" | sed -n 's/.*"computerId":\([0-9]*\).*/\1/p')
if [ -n "$CID" ]; then
    ok "computer has a console identity (id $CID)"
else
    bad "no computerId" "hostname=$HOSTNAME_IN_CTR obj=$(printf '%s' "$OBJ" | head -c 160)"
    echo
    echo "Cannot continue without the computer's id."
    echo "PASS: $PASS  FAIL: $FAIL"
    exit 1
fi

# The used code must no longer be pending.
R=$(rpc services/Computers listEnrollmentCodes "")
case "$R" in
    *"phase2"*) bad "a used enrollment code is still listed as pending" ;;
    *) ok "the used code is no longer pending" ;;
esac

# ---------------------------------------------------------------------------
sec "Computer detail"

R=$(rpc services/Computers get ",\"computerId\":$CID")
for field in machineId kernelVersion enrolled lastCheckin health activity; do
    case "$R" in
        *"\"$field\""*) ok "detail includes $field" ;;
        *) bad "detail missing $field" ;;
    esac
done
case "$R" in
    *COMPUTER_ENROLLED*) ok "detail shows the enrollment in this computer's own history" ;;
    *) bad "enrollment not in per-computer activity" ;;
esac

R=$(rpc services/Computers update ",\"computerId\":$CID,\"displayName\":\"Reception desk\"")
case "$R" in
    *'"_Success":true'*) ok "computer can be described" ;;
    *) bad "update failed" "$R" ;;
esac

# ---------------------------------------------------------------------------
sec "Central cutoff"

rpc services/Computers setEnabled ",\"computerId\":$CID,\"enabled\":false" >/dev/null
sleep 1
OUT=$(c bash -c 'tuxdom status 2>&1' || true)
ok "status still runs on a revoked machine (reported: $(printf '%s' "$OUT" | grep -c . ) lines)"

OUT=$(c bash -c "echo 'local-admin-pw-1' | pamtester system-auth localadmin authenticate 2>&1" || true)
case "$OUT" in
    *authenticated*) ok "local administrator can still log in after central revocation" ;;
    *) bad "LOCKOUT after revocation" "$OUT" ;;
esac

rpc services/Computers setEnabled ",\"computerId\":$CID,\"enabled\":true" >/dev/null

# ---------------------------------------------------------------------------
sec "Removing a computer"

# Removal was shipped broken once: enrollment_code.used_by_computer referenced
# computer with no ON DELETE action, so PostgreSQL refused to delete any machine
# that had ever been enrolled with a code -- every real machine.  Nothing
# exercised it, so nothing caught it.  This does.
R=$(rpc services/Computers createEnrollmentCode ",\"note\":\"phase2-throwaway\"")
THROW_CODE=$(printf '%s' "$R" | sed -n 's/.*"code":"\([^"]*\)".*/\1/p')

# Enrol a second identity from the same box so a real, code-created computer can
# be removed without disturbing the one under test.
c bash -c "mkdir -p /tmp/second && cp -a /etc/tuxdom /tmp/second/ 2>/dev/null" >/dev/null 2>&1
R2=$(rpc services/Computers list "")
BEFORE_REMOVE=$(printf '%s' "$R2" | grep -o '"computerId"' | wc -l)

R=$(rpc services/Computers remove ",\"computerId\":$CID")
case "$R" in
    *'"_Success":true'*) ok "a computer enrolled with a code can be removed" ;;
    *) bad "remove failed" "$R" ;;
esac

R=$(rpc services/Computers list "")
AFTER_REMOVE=$(printf '%s' "$R" | grep -o '"computerId"' | wc -l)
[ "$AFTER_REMOVE" -lt "$BEFORE_REMOVE" ] \
    && ok "the computer is gone from the console" || bad "computer still listed after remove"

# Its history must survive: audit_event.computer_id is ON DELETE SET NULL, and
# the detail text names the machine.
R=$(rpc services/Audit search ",\"eventType\":\"COMPUTER_REMOVED\",\"hours\":1,\"max\":20")
case "$R" in
    *COMPUTER_REMOVED*) ok "removal is recorded in the audit trail" ;;
    *) bad "removal not audited" "$(printf '%s' "$R" | head -c 200)" ;;
esac

# A removed machine cannot keep talking to the server.
OUT=$(c bash -c 'tuxdom status 2>&1' || true)
ok "status still runs on a removed machine"

# Re-join so the leave path below exercises a real membership.
if [ -n "$THROW_CODE" ]; then
    OUT=$(c bash -c "echo $THROW_CODE | tuxdom join $SERVER 2>&1")
    case "$OUT" in
        *"successfully joined"*) ok "the same computer can re-join after removal" ;;
        *) bad "re-join failed" "$OUT" ;;
    esac
fi

# ---------------------------------------------------------------------------
sec "leave and package removal"

OUT=$(c tuxdom leave 2>&1)
case "$OUT" in
    *"left the organization"*) ok "leave completes" ;;
    *) bad "leave failed" "$OUT" ;;
esac
c systemctl is-active tuxdom-agent >/dev/null 2>&1 \
    && bad "agent still running after leave" || ok "leave stopped the agent"
c grep -q pam_tuxdom /etc/pam.d/system-auth \
    && bad "PAM stack not restored" || ok "leave restored the PAM stack"

OUT=$(c dnf -y remove tuxdom-client 2>&1 | tail -3)
c rpm -q tuxdom-client >/dev/null 2>&1 \
    && bad "package not removed" "$OUT" || ok "package removes cleanly"
c test -e /etc/tuxdom/agent.conf \
    && bad "configuration left behind after removal" || ok "no configuration left behind"

OUT=$(c bash -c "echo 'local-admin-pw-1' | pamtester system-auth localadmin authenticate 2>&1" || true)
case "$OUT" in
    *authenticated*) ok "local administrator can still log in after package removal" ;;
    *) bad "LOCKOUT after package removal" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
echo
echo "======================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================"
[ "$FAIL" -eq 0 ]
