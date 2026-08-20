#!/usr/bin/env bash
#
# Phase 2: is the realm something an organization can DEPEND on?
#
# Phase 1 proved Kerberos could be stood up without anybody typing a Kerberos
# command.  That is a different question from whether it can be relied on, and
# these are the things that decide it:
#
#   * A person who leaves must lose their Kerberos credentials when their
#     account is disabled.  Until this phase they did not -- disabling stopped
#     console and agent authentication and left the principal issuing tickets.
#     That is the whole leaver story, and it was broken.
#
#   * A deleted account must not leave a principal behind that outlives it and
#     that a recreated username would inherit.
#
#   * The realm must be in the backup, WITH its master key, and the backup must
#     actually restore.  A backup nobody has restored is a hope.  Losing the
#     stash means every credential in the organization is unrecoverable.
#
#   * The failures whose messages name the wrong cause must be reported as
#     sentences an administrator can act on.
#
# Usage:  TUX_ADMIN_PW=... tests/vm/kerberos-phase2-test.sh [server-url] [client-ip]
#
set -uo pipefail

BASE="${1:-https://192.168.122.70:8443}"
CLIENT="${2:-192.168.122.71}"
SERVER_IP=$(printf '%s' "$BASE" | sed 's|^https\?://||; s|:.*$||')
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"
KEY="${TUX_SSH_KEY:-/tmp/sd-phase7/demo_key}"
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"
PROBE="zzphase2"
PROBE_PW='ZzPhase2!9137xK'

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec() { echo; echo "== $1"; }

s_()  { timeout 300 ssh -n -i "$KEY" $SSHO root@"$SERVER_IP" "$@" 2>/dev/null; }
#  The machine keytab lives on a CLIENT, not on the server.  Checking the
#  server for it reported the product broken when the file was simply on
#  another computer.
c_()  { timeout 300 ssh -n -i "$KEY" $SSHO root@"$CLIENT" "$@" 2>/dev/null; }
json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
rpc() { curl -sk --max-time 180 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
             -d "{\"_uuid\":\"$UUID\",\"_class\":\"$1\",\"_method\":\"$2\"$3}"; }
#  Ask the KDC, never the API: the question is what Kerberos will actually do.
has_ticket() { s_ "printf '%s\n' '$2' | kinit $1 >/dev/null 2>&1 && echo yes; kdestroy 2>/dev/null"; }

echo "======================================================================"
echo "  Can this realm be depended on?"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }
UUID=$(json "$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

for I in $(rpc services/Users list ",\"search\":\"$PROBE\"" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for u in d.get('users',[]):
    if u.get('username','').startswith('$PROBE'): print(u['userId'])"); do
    rpc services/Users delete ",\"userId\":$I" >/dev/null 2>&1
done
s_ "kadmin.local -q 'delprinc -force $PROBE' >/dev/null 2>&1"

PID=$(rpc services/Users create ",\"username\":\"$PROBE\",\"displayName\":\"Zz Phase2\",\"password\":\"$PROBE_PW\"" \
      | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
[ -n "$PID" ] && ok "a probe account exists" || { bad "could not create the probe"; exit 1; }
cleanup() { rpc services/Users delete ",\"userId\":$PID" >/dev/null 2>&1
            s_ "kadmin.local -q 'delprinc -force $PROBE' >/dev/null 2>&1"; }
trap cleanup EXIT

sec "A leaver loses their Kerberos credentials"

[ "$(has_ticket "$PROBE" "$PROBE_PW")" = "yes" ] \
    && ok "the person can get a ticket while their account is enabled" \
    || bad "the probe could not get a ticket at all"

rpc services/Users setEnabled ",\"userId\":$PID,\"enabled\":false" >/dev/null
if [ "$(has_ticket "$PROBE" "$PROBE_PW")" = "yes" ]; then
    bad "a DISABLED account still obtains Kerberos tickets" \
        "this is the leaver gap: one action was supposed to be enough"
else
    ok "disabling the account stops the realm issuing them tickets"
fi

rpc services/Users setEnabled ",\"userId\":$PID,\"enabled\":true" >/dev/null
[ "$(has_ticket "$PROBE" "$PROBE_PW")" = "yes" ] \
    && ok "and re-enabling restores them, rather than needing the account rebuilt" \
    || bad "re-enabling did not restore Kerberos access"

sec "A deleted account leaves nothing behind"

rpc services/Users delete ",\"userId\":$PID" >/dev/null
LEFT=$(s_ "kadmin.local -q 'getprinc $PROBE' 2>/dev/null | grep -c '^Principal:'")
[ "${LEFT:-1}" = "0" ] \
    && ok "deleting the account removes its principal" \
    || bad "the principal outlived the account" "a recreated username would inherit it"
PID=$(rpc services/Users create ",\"username\":\"$PROBE\",\"displayName\":\"Zz Phase2\",\"password\":\"$PROBE_PW\"" \
      | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')

sec "The realm is in the backup, and the backup restores"

MARK="zzbackupmark"
s_ "kadmin.local -q 'addprinc -pw MarkPass!9137 $MARK' >/dev/null 2>&1"
s_ "tuxdom-server backup >/dev/null 2>&1"
B=$(s_ "ls -t /var/backups/tuxdom/*.backup | head -1")
[ -n "$B" ] && ok "a backup was produced" || bad "no backup was written"

#  Both halves.  A database backed up without the key that decrypts it looks
#  like protection and is not.
s_ "tar -tf '$B' | grep -q 'kerberos/principals.dump'" \
    && ok "it contains the Kerberos database" || bad "the Kerberos database is not in the backup"
s_ "tar -tf '$B' | grep -q 'kerberos/.k5'" \
    && ok "and the master key, without which the database cannot be opened" \
    || bad "the master key stash is NOT in the backup" "the backup would restore to something unreadable"
s_ "tar -xOf '$B' ./kerberos/principals.dump 2>/dev/null | grep -q '$MARK'" \
    && ok "and the principal that existed when it was taken" || bad "the dump does not contain the marker"

#  The part that matters: destroy something and get it back.
s_ "kadmin.local -q 'delprinc -force $MARK' >/dev/null 2>&1"
GONE=$(s_ "kadmin.local -q 'getprinc $MARK' 2>/dev/null | grep -c '^Principal:'")
[ "${GONE:-1}" = "0" ] && ok "the marker was destroyed, as a disaster would" || bad "could not destroy the marker"

s_ "printf 'tuxdom\n' | tuxdom-server restore '$B' >/tmp/sd-restore.log 2>&1"
BACK=$(s_ "kadmin.local -q 'getprinc $MARK' 2>/dev/null | grep -c '^Principal:'")
[ "${BACK:-0}" = "1" ] \
    && ok "restoring the backup brought it back" \
    || bad "the restore did not recover the principal" "$(s_ 'grep -iE "kerberos|WARNING" /tmp/sd-restore.log | tail -2')"

#  And the KDC must be RUNNING afterwards, not merely reported as restarted.
#  It once said "the realm was restored and the KDC restarted" while the KDC was
#  failed, because the start was written with "|| true".
[ "$(s_ 'systemctl is-active krb5kdc')" = "active" ] \
    && ok "and the KDC is running afterwards, under SELinux enforcing" \
    || bad "the KDC is not running after the restore"
[ "$(s_ 'getenforce')" = "Enforcing" ] \
    && ok "with enforcement still on -- the restore did not need it turned off" \
    || bad "SELinux is not enforcing; this proves less than it appears to"
s_ "kadmin.local -q 'delprinc -force $MARK' >/dev/null 2>&1"

sec "The failures that name the wrong cause are reported"

H=$(rpc services/Kerberos health "")
printf '%s' "$H" | grep -q '"findings"' \
    && ok "the realm reports its health as findings" || bad "no health report" "$(printf '%s' "$H" | head -c 160)"
printf '%s' "$H" | grep -q '"summary"' \
    && ok "and summarises it in a sentence" || bad "no summary"

#  A principal with no account is the shape a failed deletion leaves.  Made on
#  purpose, so the check is proved rather than assumed.
#  Looked for BY NAME, not by the finding code.  A realm that already has other
#  orphans -- and a test server accumulates them -- makes the code present
#  either way, so a test keyed on the code cannot tell "mine is reported" from
#  "somebody else's is".  That is how this check first passed and then failed
#  for a reason that had nothing to do with the product.
s_ "kadmin.local -q 'addprinc -pw Orphan!9137 zzorphanprobe' >/dev/null 2>&1"
H=$(rpc services/Kerberos health "")
if printf '%s' "$H" | grep -q 'zzorphanprobe'; then
    ok "a principal with no account behind it is reported, by name"
else
    bad "an orphaned principal is not reported" "$(printf '%s' "$H" | head -c 200)"
fi
s_ "kadmin.local -q 'delprinc -force zzorphanprobe' >/dev/null 2>&1"
H=$(rpc services/Kerberos health "")
if printf '%s' "$H" | grep -q 'zzorphanprobe'; then
    bad "the orphan is still reported after being removed"
else
    ok "and stops being reported once it is gone"
fi

sec "Turning Kerberos on later is visible, not silent"

#  People who predate the realm cannot use Kerberos until they next set a
#  password.  That is correct -- their passwords are one-way hashes -- but it
#  must be visible rather than discovered one person at a time.
s_ "sudo -u postgres psql -d tuxdom -c \"update sd_user set kerberos_pending = true where username = '$PROBE'\" >/dev/null 2>&1"
H=$(rpc services/Kerberos health "")
printf '%s' "$H" | grep -q 'PASSWORD_NOT_YET_SET' \
    && ok "people still waiting for a Kerberos password are reported" \
    || bad "the migration state is invisible" "$(printf '%s' "$H" | head -c 200)"

rpc services/Users setPassword ",\"userId\":$PID,\"password\":\"$PROBE_PW\"" >/dev/null
PENDING=$(s_ "sudo -u postgres psql -d tuxdom -tAc \"select kerberos_pending from sd_user where username = '$PROBE'\"")
[ "$(printf '%s' "$PENDING" | tr -d ' ')" = "f" ] \
    && ok "and setting a password clears it, in the same operation" \
    || bad "setting a password did not clear the pending flag" "got: $PENDING"

sec "Tickets can actually be renewed, not merely marked renewable"

#  "Renewable" in klist is a property of the ticket; whether the KDC will
#  actually renew it is a different question, and it is the one that decides
#  whether a session outliving the ticket lifetime keeps working.  So this
#  renews one for real.
RENEW=$(s_ "printf '%s\n' '$PROBE_PW' | kinit -r 7d $PROBE >/dev/null 2>&1 && kinit -R >/dev/null 2>&1 && echo renewed; kdestroy 2>/dev/null")
[ "$RENEW" = "renewed" ] \
    && ok "an existing ticket is renewed by the KDC without the password again" \
    || bad "the KDC would not renew a renewable ticket" \
       "a session outliving the ticket lifetime would lose its credentials"

sec "A machine holds the service identities it will need"

#  Phase 3 mounts filesystems with sec=krb5p, which needs an nfs/ principal in
#  the machine's keytab -- and host/ for the machine itself.  Checked here
#  because discovering it missing during Phase 3 would look like an NFS problem.
KT=$(c_ "klist -k /var/lib/tuxdom/krb5.keytab 2>/dev/null | tail -n +4")
printf '%s' "$KT" | grep -q "host/" \
    && ok "the machine keytab holds its host identity" || bad "no host/ principal in the keytab"
printf '%s' "$KT" | grep -q "nfs/" \
    && ok "and the nfs identity Phase 3 will mount with" || bad "no nfs/ principal in the keytab"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "----------------------------------------------------------------------"
[ "$FAIL" -eq 0 ] && echo "  PHASE 2 COMPLETE: the realm can be depended on." \
                  || echo "  PHASE 2 INCOMPLETE: $FAIL check(s) failed."
echo "======================================================================"
[ "$FAIL" -eq 0 ]
