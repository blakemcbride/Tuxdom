#!/usr/bin/env bash
#
# Phase 0 exit criterion, from IMPLEMENTATION-PLAN.md section 16.
#
#   A clean Fedora 44 machine with no local account for mary lets Mary log in
#   with server-defined credentials; her home directory is created; disabling
#   her on the server denies the next login; leave restores the machine; and the
#   lockout canary passes.
#
# The client under test is installed into a throwaway Fedora 44 container, with
# its PAM stack and nsswitch.conf wired up by the real wiring scripts --
# not by the test.  The point is to exercise the actual join path, including the
# parts that can lock a machine out.
#
# Scope limit, stated rather than glossed over: a container shares the host
# kernel, so the SELinux module is NOT loaded here and every process runs
# unconfined.  This proves the PAM/NSS/authselect wiring and nothing about the
# policy -- five separate defects that each made the module a no-op passed this
# suite unnoticed.  SELinux is covered on a real VM by tests/vm/.
#
# Usage:  tests/integration/phase0-test.sh [server-url]
#
set -u

SERVER="${1:-http://localhost:8001}"
IMAGE="registry.fedoraproject.org/fedora:44"
CTR="sd-phase0-$$"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"

PASS=0
FAIL=0
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL+1)); }
sec() { echo; echo "== $1"; }

cleanup() { sudo -n podman rm -f "$CTR" >/dev/null 2>&1 || true; }
trap cleanup EXIT

c() { sudo -n podman exec "$CTR" "$@"; }
cq() { sudo -n podman exec "$CTR" "$@" >/dev/null 2>&1; }

# ---------------------------------------------------------------------------
sec "Preparing a clean Fedora 44 machine"

sudo -n podman run -d --name "$CTR" --network=host --privileged \
     "$IMAGE" sleep infinity >/dev/null 2>&1 \
  || { echo "could not start the container"; exit 1; }

c dnf -y install authselect pam openssl jansson libargon2 sudo shadow-utils \
                 openssh-server pamtester libcurl procps-ng >/dev/null 2>&1
if c test -x /usr/bin/pamtester; then ok "test machine prepared"; else bad "dnf install failed"; exit 1; fi

# Install the client exactly as the package would.
c mkdir -p /usr/libexec/tuxdom
sudo -n podman cp "$REPO/client/build/libnss_tuxdom.so.2" "$CTR:/usr/lib64/"
sudo -n podman cp "$REPO/client/build/pam_tuxdom.so"     "$CTR:/usr/lib64/security/"
sudo -n podman cp "$REPO/client/build/tuxdom-agent"      "$CTR:/usr/sbin/"
sudo -n podman cp "$REPO/client/build/tuxdom"            "$CTR:/usr/bin/"
sudo -n podman cp "$REPO/client/pam-wiring/tuxdom-pam-wire"         "$CTR:/usr/libexec/tuxdom/"
sudo -n podman cp "$REPO/client/pam-wiring/tuxdom-authselect"       "$CTR:/usr/libexec/tuxdom/"
sudo -n podman cp "$REPO/client/pam-wiring/tuxdom-pam-auth-update"  "$CTR:/usr/libexec/tuxdom/"
sudo -n podman cp "$REPO/client/packaging/50-tuxdom.sudoers" "$CTR:/etc/sudoers.d/50-tuxdom"
c chmod 0755 /usr/libexec/tuxdom/tuxdom-pam-wire /usr/libexec/tuxdom/tuxdom-authselect /usr/libexec/tuxdom/tuxdom-pam-auth-update
c chmod 0440 /etc/sudoers.d/50-tuxdom

# The emergency local administrator.  join must refuse without one.
cq useradd -m -G wheel localadmin
c bash -c 'echo "localadmin:local-admin-pw-1" | chpasswd' >/dev/null 2>&1
ok "local administrator account created"

if c id mary >/dev/null 2>&1; then
    bad "mary must not exist locally on a clean machine"
else
    ok "no local account for mary"
fi

# ---------------------------------------------------------------------------
sec "join refuses without a recovery path"

c bash -c 'gpasswd -d localadmin wheel >/dev/null 2>&1'
OUT=$(c bash -c 'echo XXXX-XXXX-XXXX | tuxdom join '"$SERVER"' 2>&1' || true)
case "$OUT" in
    *"no local administrator account"*) ok "join refuses when there is no way back in" ;;
    *) bad "join should refuse without a local admin" "$OUT" ;;
esac
cq gpasswd -a localadmin wheel

# ---------------------------------------------------------------------------
sec "Joining the organization"

ADMIN_PW="$(sed -n 's/^Password: //p' "$REPO/admin/src/main/backend/first-admin-password.txt" 2>/dev/null)"
UUID=$(curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
       -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}" \
       | sed -n 's/.*"uuid":"\([^"]*\)".*/\1/p')
[ -n "$UUID" ] || { bad "could not log into the console"; exit 1; }

rpc() { curl -s -X POST "$SERVER/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"; }

MARY_PW="mary-test-password-1"
R=$(rpc services/Users create ",\"username\":\"mary\",\"displayName\":\"Mary Chen\",\"password\":\"$MARY_PW\"")
MARY_ID=$(printf '%s' "$R" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
if [ -z "$MARY_ID" ]; then
    L=$(rpc services/Users list ",\"search\":\"mary\"")
    MARY_ID=$(printf '%s' "$L" | sed -n 's/.*"username":"mary"[^}]*"userId":\([0-9]*\).*/\1/p')
    [ -z "$MARY_ID" ] && MARY_ID=$(printf '%s' "$L" | sed -n 's/.*"userId":\([0-9]*\)[^}]*"username":"mary".*/\1/p')
    rpc services/Users setEnabled ",\"userId\":$MARY_ID,\"enabled\":true" >/dev/null
    rpc services/Users setPassword ",\"userId\":$MARY_ID,\"password\":\"$MARY_PW\"" >/dev/null
fi
[ -n "$MARY_ID" ] && ok "mary exists on the server (id $MARY_ID)" || bad "could not create mary"

CODE=$(rpc services/Computers createEnrollmentCode ",\"note\":\"phase0\"" | sed -n 's/.*"code":"\([^"]*\)".*/\1/p')
[ -n "$CODE" ] && ok "enrollment code issued" || bad "no enrollment code"

OUT=$(c bash -c "echo $CODE | tuxdom join $SERVER 2>&1")
case "$OUT" in
    *"successfully joined"*) ok "computer joined with one command" ;;
    *) bad "join failed" "$OUT" ;;
esac

# The join must have wired PAM and NSS through authselect, not by hand.
c grep -q "pam_tuxdom" /etc/pam.d/system-auth \
   && ok "PAM stack references the module" || bad "PAM stack not wired"
c grep -q "tuxdom" /etc/nsswitch.conf \
   && ok "nsswitch.conf references the module" || bad "nsswitch not wired"
c bash -c 'grep "^group:" /etc/nsswitch.conf | grep -q "SUCCESS=merge.*tuxdom"' \
   && ok "group line keeps [SUCCESS=merge] before our source" || bad "group merge action missing"
c bash -c 'grep -n "pam_unix.so" /etc/pam.d/system-auth | head -1 | cut -d: -f1 > /tmp/u; grep -n "pam_tuxdom" /etc/pam.d/system-auth | head -1 | cut -d: -f1 > /tmp/s; [ "$(cat /tmp/u)" -lt "$(cat /tmp/s)" ]' \
   && ok "pam_unix is ordered before our module" || bad "module ordering is wrong"

# ---------------------------------------------------------------------------
sec "Central identity resolves"

c bash -c '/usr/sbin/tuxdom-agent >/tmp/agent.log 2>&1 &'
sleep 5

OUT=$(c getent passwd mary 2>&1)
case "$OUT" in
    mary:*) ok "getent passwd mary -- $OUT" ;;
    *) bad "getent passwd mary" "${OUT:-no output}; agent log: $(c cat /tmp/agent.log 2>&1 | tail -3)" ;;
esac

OUT=$(c id mary 2>&1)
case "$OUT" in
    *"uid=1879048"*) ok "id mary resolves to the central uid" ;;
    *) bad "id mary" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
sec "Mary logs in with server-defined credentials"

# pamtester drives the real system-auth stack: authenticate, then acct_mgmt,
# then open_session -- the same three the login programs call.
OUT=$(c bash -c "echo '$MARY_PW' | pamtester -v system-auth mary authenticate 2>&1")
case "$OUT" in
    *successful*|*sucessful*) ok "PAM authentication succeeds with the central password" ;;
    *) bad "PAM authenticate" "$OUT" ;;
esac

OUT=$(c bash -c "echo 'wrong-password' | pamtester -v system-auth mary authenticate 2>&1")
case "$OUT" in
    *successful*|*sucessful*) bad "wrong password was accepted" "$OUT" ;;
    *) ok "wrong password is refused" ;;
esac

OUT=$(c bash -c "pamtester -v system-auth mary acct_mgmt 2>&1")
case "$OUT" in
    *successful*|*sucessful*|*"management done"*) ok "account management authorizes mary on this computer" ;;
    *) bad "acct_mgmt" "$OUT" ;;
esac

OUT=$(c bash -c "pamtester -v system-auth mary open_session 2>&1")
case "$OUT" in
    *successful*|*sucessful*) ok "session opens" ;;
    *) bad "open_session" "$OUT" ;;
esac

OUT=$(c stat -c '%U %a' /home/mary 2>&1)
case "$OUT" in
    "mary 700") ok "home directory created, owned by mary, mode 700" ;;
    *) bad "home directory" "$OUT" ;;
esac

# A real login program end to end.
OUT=$(c su -c 'id -un' - mary 2>&1)
case "$OUT" in
    mary) ok "su - mary starts a real session as the central user" ;;
    *) bad "su - mary" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
sec "Disabling mary centrally denies the next login"

rpc services/Users setEnabled ",\"userId\":$MARY_ID,\"enabled\":false" >/dev/null
sleep 1

OUT=$(c bash -c "echo '$MARY_PW' | pamtester -v system-auth mary authenticate 2>&1")
case "$OUT" in
    *successful*|*sucessful*) bad "a disabled user still authenticated" "$OUT" ;;
    *) ok "disabled user is refused immediately (online)" ;;
esac

rpc services/Users setEnabled ",\"userId\":$MARY_ID,\"enabled\":true" >/dev/null

# ---------------------------------------------------------------------------
sec "Lockout canary (IMPLEMENTATION-PLAN section 13.4)"

canary() {  # canary <label>
    local out
    out=$(c bash -c "echo 'local-admin-pw-1' | pamtester -v system-auth localadmin authenticate 2>&1")
    case "$out" in
        *successful*|*sucessful*) ok "local administrator can still log in -- $1" ;;
        *) bad "LOCKOUT: local administrator cannot log in -- $1" "$out" ;;
    esac
}

canary "while joined and the agent is running"

cq pkill -f /usr/sbin/tuxdom-agent
sleep 1
canary "with the agent stopped"

OUT=$(c bash -c "echo '$MARY_PW' | pamtester system-auth mary authenticate 2>&1" || true)
case "$OUT" in
    *successful*|*sucessful*) bad "central login worked with no agent and no cache" ;;
    *) ok "central login fails closed when the agent is down" ;;
esac

c bash -c 'echo garbage > /var/lib/tuxdom/policy.json'
canary "with a corrupted policy file"

c bash -c 'echo garbage > /var/lib/tuxdom/machine.key'
canary "with a corrupted machine key"

c bash -c 'rm -f /var/lib/tuxdom/*'
canary "with all agent state deleted"

OUT=$(c bash -c 'sudo -l -U localadmin 2>&1' || true)
case "$OUT" in
    *"(ALL"*) ok "local administrator retains sudo throughout" ;;
    *) bad "local admin lost sudo" "$OUT" ;;
esac

# ---------------------------------------------------------------------------
sec "leave restores the machine"

OUT=$(c tuxdom leave 2>&1)
case "$OUT" in
    *"left the organization"*) ok "leave completes" ;;
    *) bad "leave" "$OUT" ;;
esac

c grep -q "pam_tuxdom" /etc/pam.d/system-auth \
   && bad "PAM stack still references the module after leave" || ok "PAM stack restored"
c grep -q "tuxdom" /etc/nsswitch.conf \
   && bad "nsswitch still references the module after leave" || ok "nsswitch.conf restored"
c test -f /etc/tuxdom/agent.conf \
   && bad "configuration left behind" || ok "configuration removed"

canary "after leaving"

OUT=$(c getent passwd mary 2>&1)
[ -z "$OUT" ] && ok "mary no longer resolves after leaving" || bad "mary still resolves" "$OUT"

# ---------------------------------------------------------------------------
echo
echo "======================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================"
echo
echo "Not covered here: SELinux enforcement.  A container shares the host kernel"
echo "and runs unconfined, so client/selinux/tuxdom.pp is neither loaded"
echo "nor exercised -- a completely broken policy passes this suite.  It is"
echo "covered separately, on a real VM, by tests/vm/."
echo
[ "$FAIL" -eq 0 ]
