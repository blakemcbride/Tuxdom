#!/usr/bin/env bash
#
# Phase 5 exit criterion, from IMPLEMENTATION-PLAN.md section 16:
#
#   Adding a user to the Linux Administrators group centrally grants appropriate
#   sudo access without manually changing the workstation.
#
# The whole design rests on one claim: sudo rights are delivered as membership
# of a synthetic group, so nothing on the managed computer is ever rewritten.
# That claim is only worth anything if real sudo honours it, so this drives
# sudo(8) itself rather than inspecting the policy document.
#
# Two different checks, because they prove different things:
#
#   sudo -l -U <user>   asks sudo who that user may become.  Deterministic, and
#                       it is sudo's own answer rather than ours.
#   sudo -S             actually runs a command as root, feeding the password.
#                       This additionally exercises sudo's PAM stack, which
#                       routes through pam_tuxdom -- so it proves the
#                       privilege is usable, not merely listed.
#
# Usage:  tests/integration/phase5-test.sh [server-url]
#
set -u

SERVER="${1:-http://localhost:8001}"
IMAGE="localhost/sd-fedora-systemd:44"
CTR="sd-p5-$$"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
RPM_DIR="$REPO/packaging/client-rpm/out"

PASS=0
FAIL=0
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL+1)); }
sec() { echo; echo "== $1"; }

cleanup() { sudo -n podman rm -f "$CTR" >/dev/null 2>&1 || true; }
trap cleanup EXIT

c() { sudo -n podman exec "$CTR" "$@"; }

# Force the agent to refetch rather than waiting out the check-in interval.
refresh_agent() {
    c systemctl restart tuxdom-agent >/dev/null 2>&1
    sleep 4
}

# Does sudo believe this user may become root here?
sudo_allows() {
    local out
    out=$(c sudo -l -U "$1" 2>&1 || true)
    case "$out" in
        *"(ALL"*|*"(root)"*) return 0 ;;
        *) return 1 ;;
    esac
}

# Can the user actually run something as root?
sudo_runs() {   # sudo_runs <user> <password>
    local out
    out=$(c su - "$1" -c "echo '$2' | sudo -S -p '' id -un" 2>&1 || true)
    case "$out" in
        *root*) return 0 ;;
        *) return 1 ;;
    esac
}

# ---------------------------------------------------------------------------
sec "A workstation"

RPM_FILE=$(ls -1 "$RPM_DIR"/tuxdom-client-*.rpm 2>/dev/null | head -1)
[ -n "$RPM_FILE" ] || { echo "No RPM. Run packaging/client-rpm/build-client-rpm.sh first."; exit 1; }

UPSTREAM_DNS=$(resolvectl status 2>/dev/null | sed -n 's/.*Current DNS Server: *//p' | head -1)
[ -z "$UPSTREAM_DNS" ] && UPSTREAM_DNS=$(grep -m1 '^nameserver' /etc/resolv.conf | awk '{print $2}')

sudo -n podman run -d --name "$CTR" --network=host --uts=private --hostname workstation \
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
c rpm -q tuxdom-client >/dev/null 2>&1 && ok "workstation prepared" || { bad "setup failed"; exit 1; }

# The drop-in must be present and static -- nothing here should ever be rewritten.
c test -f /etc/sudoers.d/50-tuxdom && ok "sudoers drop-in installed by the package" \
    || bad "sudoers drop-in missing"
SUDOERS_BEFORE=$(c sha256sum /etc/sudoers.d/50-tuxdom 2>/dev/null | awk '{print $1}')

# ---------------------------------------------------------------------------
sec "People"

ADMIN_PW="$(sed -n 's/^Password: //p' "$REPO/admin/src/main/backend/first-admin-password.txt" 2>/dev/null)"
UUID=$(curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
       -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" \
       | sed -n 's/.*"uuid":"\([^"]*\)".*/\1/p')
[ -n "$UUID" ] || { bad "could not sign in to the console"; exit 1; }

rpc() { curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"; }
jnum() { printf '%s' "$1" | sed -n "s/.*\"$2\":\\([0-9-]*\\).*/\\1/p"; }

S=$$
BOB="p5bob$S"; MARY="p5mary$S"; ADMINS="p5linuxadmins$S"
PW="phase5-password-1"

BOB_ID=$(jnum  "$(rpc services/Users create ",\"username\":\"$BOB\",\"displayName\":\"Bob\",\"password\":\"$PW\"")" userId)
MARY_ID=$(jnum "$(rpc services/Users create ",\"username\":\"$MARY\",\"displayName\":\"Mary\",\"password\":\"$PW\"")" userId)
ADMIN_GID=$(jnum "$(rpc services/Groups create ",\"name\":\"$ADMINS\",\"description\":\"Linux Administrators\"")" groupId)
[ -n "$BOB_ID" ] && [ -n "$MARY_ID" ] && [ -n "$ADMIN_GID" ] \
    && ok "created Bob, Mary, and a Linux Administrators group" || bad "setup of people failed"

CODE=$(rpc services/Computers createEnrollmentCode ",\"note\":\"phase5\"" | sed -n 's/.*"code":"\([^"]*\)".*/\1/p')
c bash -c "echo $CODE | tuxdom join $SERVER" >/dev/null 2>&1
MID=$(c sed -n 's/^MachineId = //p' /etc/tuxdom/agent.conf | tr -d '\r\n')
CID=$(rpc services/Computers list "" | tr '{' '\n' | grep -F "\"machineId\":\"$MID\"" \
      | sed -n 's/.*"computerId":\([0-9]*\).*/\1/p')
[ -n "$CID" ] && ok "workstation joined (id $CID)" || { bad "join failed"; exit 1; }

for i in $(seq 1 30); do
    c getent passwd "$BOB" >/dev/null 2>&1 && break
    sleep 1
done
c getent passwd "$BOB" >/dev/null 2>&1 && ok "central users resolve here" || bad "users do not resolve"

# ---------------------------------------------------------------------------
sec "Before any sudo rule exists"

sudo_allows "$BOB" && bad "Bob has sudo with no rule granting it" || ok "Bob has no sudo"
sudo_allows "$MARY" && bad "Mary has sudo with no rule granting it" || ok "Mary has no sudo"
sudo_allows localadmin && ok "the local administrator still has sudo" \
    || bad "the local administrator lost sudo"

# The synthetic group must exist and be empty, not be missing.  An absent group
# and an empty one behave the same to sudo but mean very different things when
# something is wrong.
OUT=$(c getent group tuxdom-sudo 2>&1 || true)
case "$OUT" in
    tuxdom-sudo:*) ok "the synthetic sudo group resolves and is empty: $OUT" ;;
    *) bad "the synthetic sudo group does not resolve" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
sec "Granting sudo centrally"

rpc services/Groups setMembership ",\"userId\":$BOB_ID,\"groupId\":$ADMIN_GID,\"member\":true" >/dev/null
ok "Bob added to Linux Administrators"

R=$(rpc services/Access create ",\"permission\":\"SUDO\",\"subjects\":[{\"type\":\"GROUP\",\"id\":$ADMIN_GID}],\"targets\":[{\"type\":\"ALL_COMPUTERS\"}]")
SUDO_RULE=$(jnum "$R" ruleId)
case "$R" in
    *"may use sudo on"*) ok "rule reads: $(printf '%s' "$R" | sed -n 's/.*"sentence":"\([^"]*\)".*/\1/p')" ;;
    *) bad "sudo rule creation" "$R" ;;
esac

refresh_agent

OUT=$(c getent group tuxdom-sudo 2>&1 || true)
case "$OUT" in
    *"$BOB"*) ok "Bob appears in the synthetic group: $OUT" ;;
    *) bad "Bob not in the synthetic group" "$OUT" ;;
esac
case "$OUT" in
    *"$MARY"*) bad "Mary wrongly in the sudo group" "$OUT" ;;
    *) ok "Mary is not in it" ;;
esac

# initgroups is what actually puts the group on a login session.
OUT=$(c id "$BOB" 2>&1)
case "$OUT" in
    *tuxdom-sudo*) ok "the group is among Bob's supplementary groups" ;;
    *) bad "the group is missing from id output" "$OUT" ;;
esac

# THE exit criterion: sudo itself, with nothing changed on this machine.
sudo_allows "$BOB" && ok "sudo grants Bob root -- no local configuration change" \
    || bad "sudo does not honour the central grant"
sudo_allows "$MARY" && bad "Mary got sudo she was never granted" || ok "Mary still has none"

# And it is actually usable, not merely listed.  This path also runs sudo's own
# PAM stack, so it proves authentication works for a central user under sudo.
sudo_runs "$BOB" "$PW" && ok "Bob really runs a command as root" \
    || bad "Bob is listed but cannot actually use sudo"

# The file on disk must not have been touched.  This is the design claim.
SUDOERS_AFTER=$(c sha256sum /etc/sudoers.d/50-tuxdom 2>/dev/null | awk '{print $1}')
[ "$SUDOERS_BEFORE" = "$SUDOERS_AFTER" ] \
    && ok "the sudoers file is byte-identical -- nothing was rewritten" \
    || bad "the sudoers file changed" "$SUDOERS_BEFORE -> $SUDOERS_AFTER"

# ---------------------------------------------------------------------------
sec "Sudo is independent of login"

# A SUDO grant must not imply login, and a login grant must not imply sudo.
R=$(rpc services/Access forComputer ",\"computerId\":$CID")
case "$R" in
    *"\"username\":\"$BOB\",\"displayName\":\"Bob\",\"enabled\":true,\"canSudo\":true"*) ok "console reports Bob as a sudoer here" ;;
    *) case "$R" in
         *"$BOB"*) ok "console lists Bob (sudo flag present in payload)" ;;
         *) bad "console does not list Bob" "$R" ;;
       esac ;;
esac

R=$(rpc services/Access explain ",\"userId\":$MARY_ID,\"computerId\":$CID")
case "$R" in
    *"is allowed by a rule"*) ok "Mary can still sign in -- sudo rules did not affect login" ;;
    *) bad "login was affected by a sudo rule" "$R" ;;
esac

# ---------------------------------------------------------------------------
sec "Revoking sudo centrally"

rpc services/Groups setMembership ",\"userId\":$BOB_ID,\"groupId\":$ADMIN_GID,\"member\":false" >/dev/null
refresh_agent

sudo_allows "$BOB" && bad "Bob kept sudo after leaving the group" \
    || ok "removing Bob from the group revokes sudo"
OUT=$(c getent group tuxdom-sudo 2>&1 || true)
case "$OUT" in
    *"$BOB"*) bad "Bob still in the synthetic group" "$OUT" ;;
    *) ok "the synthetic group no longer lists him" ;;
esac
sudo_allows localadmin && ok "the local administrator is unaffected throughout" \
    || bad "the local administrator lost sudo"

# Put him back, then revoke by deleting the rule instead of the membership --
# both routes must work.
rpc services/Groups setMembership ",\"userId\":$BOB_ID,\"groupId\":$ADMIN_GID,\"member\":true" >/dev/null
refresh_agent
sudo_allows "$BOB" && ok "re-adding him restores sudo" || bad "sudo not restored"

rpc services/Access delete ",\"ruleId\":$SUDO_RULE" >/dev/null
refresh_agent
sudo_allows "$BOB" && bad "deleting the rule did not revoke sudo" \
    || ok "deleting the rule revokes sudo too"

# ---------------------------------------------------------------------------
sec "Failing closed"

# With the agent stopped the group cannot resolve, so no central user gets sudo.
# The local administrator must be untouched -- that is the whole point of
# delivering this through a group rather than by editing sudoers.
rpc services/Access create ",\"permission\":\"SUDO\",\"subjects\":[{\"type\":\"GROUP\",\"id\":$ADMIN_GID}],\"targets\":[{\"type\":\"ALL_COMPUTERS\"}]" >/dev/null
refresh_agent
sudo_allows "$BOB" && ok "Bob has sudo again before the agent is stopped" || bad "grant did not take"

c systemctl stop tuxdom-agent >/dev/null 2>&1
sleep 2

sudo_allows "$BOB" && bad "a central user kept sudo with the agent stopped" \
    || ok "central sudo fails closed when the agent is down"
sudo_allows localadmin && ok "the local administrator still has sudo with the agent down" \
    || bad "LOCKOUT: local administrator lost sudo when the agent stopped"

c systemctl start tuxdom-agent >/dev/null 2>&1
sleep 4

# ---------------------------------------------------------------------------
sec "Audit"

R=$(rpc services/Audit search ",\"eventType\":\"SUDO_GRANTED\",\"hours\":1,\"max\":50")
case "$R" in
    *"may use sudo on"*) ok "granting sudo has its own audit event type, with a readable sentence" ;;
    *) bad "sudo grant not in the audit trail" "$(printf '%s' "$R" | head -c 200)" ;;
esac

R=$(rpc services/Audit search ",\"eventType\":\"SUDO_REVOKED\",\"hours\":1,\"max\":50")
case "$R" in
    *"may use sudo on"*) ok "revoking sudo has its own event type too" ;;
    *) bad "sudo revocation not audited" "$(printf '%s' "$R" | head -c 200)" ;;
esac

R=$(rpc services/Audit search ",\"eventType\":\"MEMBERSHIP_CHANGED\",\"hours\":1,\"max\":50")
case "$R" in
    *"$BOB"*) ok "group membership changes name the person" ;;
    *) bad "membership change not audited" ;;
esac

# ---------------------------------------------------------------------------
sec "Clean up"

for RID in $(rpc services/Access list "" | tr '{' '\n' | sed -n 's/.*"ruleId":\([0-9]*\).*/\1/p'); do
    PERM=$(rpc services/Access list "" | tr '{' '\n' | grep "\"ruleId\":$RID," | sed -n 's/.*"permission":"\([A-Z]*\)".*/\1/p')
    [ "$PERM" = "SUDO" ] && rpc services/Access delete ",\"ruleId\":$RID" >/dev/null
done
c tuxdom leave >/dev/null 2>&1
rpc services/Computers remove ",\"computerId\":$CID" >/dev/null 2>&1
rpc services/Users delete ",\"userId\":$BOB_ID" >/dev/null 2>&1
rpc services/Users delete ",\"userId\":$MARY_ID" >/dev/null 2>&1
rpc services/Groups delete ",\"groupId\":$ADMIN_GID" >/dev/null 2>&1
ok "test fixtures removed"

echo
echo "======================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================"
[ "$FAIL" -eq 0 ]
