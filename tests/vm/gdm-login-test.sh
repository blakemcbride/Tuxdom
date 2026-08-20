#!/usr/bin/env bash
#
# A real graphical login, under SELinux enforcing.
#
# This is the last row of docs/failure-matrix.md that was asserted rather than
# exercised. `xdm_t`'s grant was checked against the loaded policy with
# sesearch, which is real evidence and is not the same as having logged in: the
# policy can be right while something else on the graphical path is wrong, and
# every other login domain in this project was verified by driving the actual
# program.
#
# HOW IT DRIVES THE GREETER
#
# gdm cannot be exercised from inside the guest -- xdm_t is entered only when
# systemd starts gdm, and a PAM conversation run from a root shell is
# unconfined_t, which is precisely the thing that would make the test
# meaningless. So the keystrokes come from outside, through libvirt:
# "virsh send-key" delivers them to the VM's input device exactly as a keyboard
# would, and "virsh screenshot" shows what the greeter did with them.
#
# The VM therefore needs a graphics device (--graphics vnc) rather than
# --graphics none, which is the only difference from the other test machines.
#
# Usage:  tests/vm/gdm-login-test.sh [domain] [ip]
#
set -uo pipefail

DOMAIN="${1:-sd-gdm}"
IP="${2:-192.168.122.75}"
KEY="${TUX_DEMO_KEY:-/tmp/sd-phase7/demo_key}"
USER_NAME="${TUX_USER:-mary}"
USER_PW="${TUX_PASSWORD:-mary-demo-password-1}"
SHOTS="${TUX_SHOT_DIR:-/tmp/sd-gdm-shots}"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

g_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$IP" "$@"; }

key_() { sudo -n virsh send-key "$DOMAIN" --codeset linux "$1" >/dev/null 2>&1; sleep 0.12; }

# Type a string one keystroke at a time.  send-key presses everything named in a
# single call together, as a chord, so each character has to be its own call.
type_() {
    local s="$1" c k i
    for (( i=0; i<${#s}; i++ )); do
        c="${s:$i:1}"
        case "$c" in
            [a-z]) k="KEY_$(printf '%s' "$c" | tr 'a-z' 'A-Z')" ;;
            [0-9]) k="KEY_$c" ;;
            -)     k="KEY_MINUS" ;;
            .)     k="KEY_DOT" ;;
            _)     echo "        (underscore needs shift; not supported here)" ; continue ;;
            *)     echo "        (unmapped character '$c'; use a password of letters, digits, - and .)"; continue ;;
        esac
        key_ "$k"
    done
}

shot_() {   # shot_ <name>
    mkdir -p "$SHOTS"
    sudo -n virsh screenshot "$DOMAIN" "$SHOTS/$1.png" >/dev/null 2>&1
}

echo "======================================================================"
echo "  Graphical login under SELinux  ($DOMAIN at $IP)"
echo "======================================================================"

# ---------------------------------------------------------------- preconditions
sec "Preconditions"

[ "$(g_ 'getenforce' 2>/dev/null)" = "Enforcing" ] \
    && ok "SELinux is enforcing" \
    || { bad "SELinux is not enforcing; this test would prove nothing"; echo; exit 1; }

g_ "getent passwd $USER_NAME" >/dev/null 2>&1 \
    && ok "$USER_NAME resolves (the machine is joined)" \
    || { bad "$USER_NAME does not resolve"; echo; exit 1; }

g_ 'systemctl is-active --quiet gdm' \
    && ok "gdm is running" \
    || { bad "gdm is not running"; echo; exit 1; }

XDM=$(g_ "ps -eZ | grep -c xdm_t" 2>/dev/null)
[ "${XDM:-0}" -gt 0 ] \
    && ok "gdm is running in xdm_t ($XDM processes) -- the domain under test" \
    || bad "no process is running in xdm_t; gdm is not confined here"

# ---------------------------------------------------------------- a known greeter
#
# Blind keystrokes only mean something if the greeter is in a known state, and
# by default it is not.  The default greeter shows a user list and reaches a
# typed username through "Not listed?", which is a fixed number of DOWN presses
# below the last entry -- except that the number is not knowable from outside.
# Three sources disagree about it: /etc/passwd lists two accounts here,
# AccountsService caches two, and the greeter draws one, because it hides the
# passwordless cloud-init account.  Worse, the list grows: AccountsService
# caches a central user after her first login, so a run that passed once
# navigates somewhere else the second time.  The first version of this test hit
# both -- once selecting the local admin and typing mary's password into it,
# once sailing past "Not listed?" into the accessibility menu.
#
# So the list is turned off for the duration.  The greeter then presents a bare
# username field: nothing to navigate, and the same keystrokes every run.  What
# is under test is unchanged -- gdm-password's PAM conversation, running in
# xdm_t, is identical either way -- and hiding the user list is a common
# real-world setting in its own right.
#
# The setting lives in gdm's dconf database, not in /etc/gdm/custom.conf.  The
# custom.conf key is widely repeated and silently ineffective on current GNOME:
# it was written, greeted a clean "PASS" from a grep of the file, and the
# greeter went on drawing the user list anyway.  The grep below asks the
# database that gdm actually reads.
g_ "mkdir -p /etc/dconf/db/gdm.d && printf '[org/gnome/login-screen]\ndisable-user-list=true\n' > /etc/dconf/db/gdm.d/99-tuxdom-test && dconf update" >/dev/null 2>&1

g_ 'dconf dump /org/gnome/login-screen/ 2>/dev/null | grep -q "disable-user-list=true" || grep -rqs "disable-user-list=true" /etc/dconf/db/gdm.d/' \
    && ok "the greeter's user list is off, so it asks for a username" \
    || bad "could not turn off the greeter's user list"

restore_gdm() {
    g_ 'rm -f /etc/dconf/db/gdm.d/99-tuxdom-test && dconf update && systemctl restart gdm' >/dev/null 2>&1
}
trap restore_gdm EXIT

# Everything after this point is judged against this offset and this timestamp.
# Both matter: a journal search with no lower bound will happily match a login
# from an earlier run and report success for a session that was never created.
OFFSET=$(g_ 'stat -c %s /var/log/audit/audit.log' 2>/dev/null)
STAMP=$(g_ "date '+%Y-%m-%d %H:%M:%S'" 2>/dev/null)

# Start from the greeter rather than a session left by an earlier run.
g_ 'loginctl terminate-user '"$USER_NAME"' >/dev/null 2>&1; systemctl restart gdm' >/dev/null 2>&1
sleep 30
shot_ 01-greeter

# ---------------------------------------------------------------- the login
sec "Logging in as $USER_NAME at the greeter"

type_ "$USER_NAME"
key_ KEY_ENTER
sleep 6
shot_ 02-password-prompt

# Reaching a password prompt already proves something: the greeter resolved a
# user it could only have learned about through our NSS module.
g_ "journalctl -u gdm --since '$STAMP' --no-pager 2>/dev/null | grep -qi 'unknown user'" \
    && bad "the greeter did not recognize $USER_NAME" \
    || ok "the greeter accepted the central username"

type_ "$USER_PW"
key_ KEY_ENTER
echo "  waiting for the session..."

SESS=""
for _ in $(seq 1 20); do
    sleep 5
    SESS=$(g_ "loginctl list-sessions --no-legend 2>/dev/null | grep -w $USER_NAME" 2>/dev/null)
    [ -n "$SESS" ] && break
done
shot_ 03-session

# ---------------------------------------------------------------- the session
sec "The session"
if [ -n "$SESS" ]; then
    ok "a session exists for $USER_NAME"
    printf '%s\n' "$SESS" | sed 's/^/        /'
else
    bad "no session was created for $USER_NAME" "$(g_ 'loginctl list-sessions --no-legend' 2>/dev/null)"
fi

printf '%s' "$SESS" | grep -q "seat0" \
    && ok "it is a seat0 session -- a graphical login, not a console one" \
    || bad "the session is not on seat0"

UID_=$(g_ "loginctl show-user $USER_NAME -p UID --value" 2>/dev/null | tr -d ' ')
case "$UID_" in
    18790*) ok "the session runs as the central uid ($UID_)" ;;
    *)      bad "unexpected uid for the session: $UID_" ;;
esac

# Scoped to this run.  Unscoped, this matched a login from an hour earlier and
# reported PASS while the session under test had never been created at all.
g_ "journalctl SYSLOG_FACILITY=10 --since '$STAMP' --no-pager 2>/dev/null | grep -q 'gdm-password.*session opened for user $USER_NAME'" \
    && ok "gdm's own PAM stack opened the session, during this run" \
    || bad "no gdm-password session record for $USER_NAME since $STAMP"

# Matched by shape rather than by field number: the column a context lands in
# depends on whether ls prints an ACL marker.
HOME_CTX=$(g_ "ls -ldZ /home/$USER_NAME 2>/dev/null | grep -o '[a-z_]*_u:[a-z_]*_r:[a-z_]*_t:s0'" 2>/dev/null)
printf '%s' "$HOME_CTX" | grep -q user_home_dir_t \
    && ok "her home directory is correctly labelled ($HOME_CTX)" \
    || bad "home directory label is wrong" "${HOME_CTX:-(no context found)}"

# ---------------------------------------------------------------- denials
sec "SELinux was silent"

TOTAL=$(g_ "tail -c +$((OFFSET+1)) /var/log/audit/audit.log | grep -c 'avc:  denied'" 2>/dev/null | tr -d ' ')
OURS=$(g_ "tail -c +$((OFFSET+1)) /var/log/audit/audit.log | grep 'avc:  denied' | grep -c tuxdom" 2>/dev/null | tr -d ' ')
XDMD=$(g_ "tail -c +$((OFFSET+1)) /var/log/audit/audit.log | grep 'avc:  denied' | grep -c xdm_t" 2>/dev/null | tr -d ' ')

[ "${OURS:-0}" -eq 0 ] && ok "no denial mentions tuxdom" \
                       || bad "$OURS denial(s) mention tuxdom" \
                              "$(g_ "tail -c +$((OFFSET+1)) /var/log/audit/audit.log | grep 'avc:  denied' | grep tuxdom | head -2")"
[ "${XDMD:-0}" -eq 0 ] && ok "no denial involves xdm_t" \
                       || bad "$XDMD denial(s) involve xdm_t" \
                              "$(g_ "tail -c +$((OFFSET+1)) /var/log/audit/audit.log | grep 'avc:  denied' | grep xdm_t | head -2")"
echo "        (total denials of every kind during the login: ${TOTAL:-0})"

echo
echo "  screenshots: $SHOTS"
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
