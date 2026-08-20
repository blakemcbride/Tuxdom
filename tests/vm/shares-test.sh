#!/usr/bin/env bash
#
# Phase 3: one machine shares a directory, another mounts it, and the
# per-user permissions are enforced against the actual person.
#
# THE POINT OF THE WHOLE EXERCISE is the last part.  Everything else -- the
# export appearing, the mount appearing -- would work just as well with
# sec=sys and per-machine trust.  What Kerberos bought is that "mary may write
# and jo may not" is enforced against mary and jo rather than against the
# computer they happen to be sitting at.
#
# So the permissions are tested AS THOSE PEOPLE, by attempting writes and
# requiring the right ones to fail.  Reading the export file back would prove
# nothing.
#
# Usage:  TUX_ADMIN_PW=... tests/vm/shares-test.sh [server-url] [exporter-ip] [importer-ip]
#
set -uo pipefail

BASE="${1:-https://192.168.122.70:8443}"
EXPORTER="${2:-192.168.122.72}"
IMPORTER="${3:-192.168.122.71}"
SERVER_IP=$(printf '%s' "$BASE" | sed 's|^https\?://||; s|:.*$||')
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"
KEY="${TUX_SSH_KEY:-/tmp/sd-phase7/demo_key}"
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

SHARE=zzshare
SHARE_PATH=/srv/zzshare
MOUNT_AT=/mnt/zzshare
WRITER=zzwriter
READER=zzreader
PW='ZzShares!9137xK'

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec() { echo; echo "== $1"; }

e_() { timeout 300 ssh -n -i "$KEY" $SSHO root@"$EXPORTER" "$@" 2>/dev/null; }
i_() { timeout 300 ssh -n -i "$KEY" $SSHO root@"$IMPORTER" "$@" 2>/dev/null; }
json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
rpc() { curl -sk --max-time 180 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
             -d "{\"_uuid\":\"$UUID\",\"_class\":\"$1\",\"_method\":\"$2\"$3}"; }
cid()  { rpc services/Computers list "" | python3 -c "
import json,sys
d=json.load(sys.stdin)
rows=[c for c in d.get('computers',[]) if c.get('hostname')=='$1']
rows.sort(key=lambda c: c.get('lastCheckin') or 0, reverse=True)
print(rows[0]['computerId'] if rows else '')"; }

echo "======================================================================"
echo "  A shared directory, and who may write to it"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }
UUID=$(json "$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}")" uuid)
[ -n "$UUID" ] && ok "signed in" || { bad "could not sign in"; exit 1; }

EXP_HOST=$(e_ hostname); IMP_HOST=$(i_ hostname)
EXP_ID=$(cid "$EXP_HOST"); IMP_ID=$(cid "$IMP_HOST")
[ -n "$EXP_ID" ] && [ -n "$IMP_ID" ] && ok "both computers are known ($EXP_HOST offers, $IMP_HOST mounts)" \
    || { bad "could not identify the computers"; exit 1; }

#  Leftovers
for S in $(rpc services/FileShares list "" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for s in d.get('shares',[]):
    if s.get('name','').startswith('$SHARE'): print(s['fileShareId'])"); do
    rpc services/FileShares remove ",\"fileShareId\":$S" >/dev/null 2>&1
done
for U in $(rpc services/Users list ',"search":"zz"' | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for u in d.get('users',[]):
    if u.get('username') in ('$WRITER','$READER'): print(u['userId'])"); do
    rpc services/Users delete ",\"userId\":$U" >/dev/null 2>&1
done

WID=$(rpc services/Users create ",\"username\":\"$WRITER\",\"displayName\":\"Zz Writer\",\"password\":\"$PW\"" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
RID=$(rpc services/Users create ",\"username\":\"$READER\",\"displayName\":\"Zz Reader\",\"password\":\"$PW\"" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
[ -n "$WID" ] && [ -n "$RID" ] && ok "two people exist: one who may write, one who may only read" \
    || { bad "could not create the probe users"; exit 1; }

cleanup() {
    rpc services/FileShares remove ",\"fileShareId\":${SID:-0}" >/dev/null 2>&1
    [ -n "${WID:-}" ] && rpc services/Users delete ",\"userId\":$WID" >/dev/null 2>&1
    rpc services/Users delete ",\"userId\":$RID" >/dev/null 2>&1
    i_ "systemctl stop $(printf '%s' "${MOUNT_AT#/}" | tr / -).automount >/dev/null 2>&1; rm -rf $MOUNT_AT" >/dev/null 2>&1
    e_ "rm -rf $SHARE_PATH" >/dev/null 2>&1
}
trap cleanup EXIT

sec "The refusals, which matter more than the creations"

R=$(rpc services/FileShares create ",\"computerId\":$EXP_ID,\"name\":\"bad\",\"localPath\":\"/etc\"")
printf '%s' "$R" | grep -q '"_Success":false' && ok "/etc cannot be shared" || bad "/etc was accepted as a share"
R=$(rpc services/FileShares create ",\"computerId\":$EXP_ID,\"name\":\"bad2\",\"localPath\":\"/srv/../etc\"")
printf '%s' "$R" | grep -q '"_Success":false' && ok "a path containing .. is refused" || bad ".. was accepted"

sec "Offering a directory"

e_ "mkdir -p $SHARE_PATH && chmod 755 $SHARE_PATH"
R=$(rpc services/FileShares create ",\"computerId\":$EXP_ID,\"name\":\"$SHARE\",\"localPath\":\"$SHARE_PATH\"")
SID=$(printf '%s' "$R" | sed -n 's/.*"fileShareId":\([0-9]*\).*/\1/p')
[ -n "$SID" ] && ok "the directory is shared as \"$SHARE\"" || { bad "could not create the share" "$R"; exit 1; }

R=$(rpc services/FileShares mount ",\"fileShareId\":$SID,\"computerId\":$EXP_ID,\"mountPoint\":\"/mnt/self\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "the exporter cannot mount its own share" || bad "a machine mounted its own export"
R=$(rpc services/FileShares mount ",\"fileShareId\":$SID,\"computerId\":$IMP_ID,\"mountPoint\":\"/usr\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "and nothing may be mounted over /usr" || bad "a mount over /usr was accepted"

rpc services/FileShares setPermission ",\"fileShareId\":$SID,\"subjectType\":\"USER\",\"subjectId\":$WID,\"access\":\"WRITE\"" >/dev/null
rpc services/FileShares setPermission ",\"fileShareId\":$SID,\"subjectType\":\"USER\",\"subjectId\":$RID,\"access\":\"READ\"" >/dev/null
rpc services/FileShares setPermission ",\"fileShareId\":$SID,\"subjectType\":\"EVERYONE\",\"access\":\"NONE\"" >/dev/null
R=$(rpc services/FileShares list "")
printf '%s' "$R" | grep -q "may read and write it" \
    && ok "the permissions read back as sentences" || bad "no sentence for the permissions"

R=$(rpc services/FileShares mount ",\"fileShareId\":$SID,\"computerId\":$IMP_ID,\"mountPoint\":\"$MOUNT_AT\"")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "and the other computer is told to mount it at $MOUNT_AT" || bad "could not create the mount" "$R"

sec "The machines act on it"

e_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
i_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
for i in $(seq 1 12); do
    sleep 10
    e_ "test -f /etc/exports.d/tuxdom.exports" && break
done
e_ "grep -q '$SHARE_PATH' /etc/exports.d/tuxdom.exports" \
    && ok "the exporter wrote its own exports file, not the administrator's" \
    || bad "no export appeared" "$(e_ 'cat /etc/exports.d/tuxdom.exports 2>/dev/null | head -3')"
e_ "grep -q 'sec=krb5p' /etc/exports.d/tuxdom.exports" \
    && ok "and exported it with sec=krb5p, never sec=sys" || bad "the export is not Kerberos-protected"
e_ "grep -q 'root_squash' /etc/exports.d/tuxdom.exports" \
    && ok "with root_squash, so a client's root is not the server's" || bad "root_squash is missing"

#  By NUMERIC uid, because that is what the ACL holds -- and deliberately so:
#  setfacl resolves names through NSS on the exporting machine, and the people
#  named in a share's permissions need not be allowed to log in there, so their
#  names do not resolve and every setfacl fails.  A uid is the same number on
#  every machine here, which is what central allocation bought.
WUID=$(rpc services/Users get ",\"userId\":$WID" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
u=d.get('user') or d
print(u.get('uid') or u.get('posixUid') or '')")
ACL=$(e_ "getfacl -pn $SHARE_PATH 2>/dev/null")
if [ -n "$WUID" ] && printf '%s' "$ACL" | grep -q "user:$WUID:rwx"; then
    ok "the writer has an ACL entry allowing writes (uid $WUID)"
else
    bad "no ACL for the writer" "$ACL"
fi
if [ -n "$WUID" ] && printf '%s' "$ACL" | grep -q "default:user:$WUID"; then
    ok "and a default entry, so new files inherit it"
else
    bad "no default ACL; new files would not inherit"
fi

i_ "test -f /run/systemd/system/$(printf '%s' "${MOUNT_AT#/}" | tr / -).automount" \
    && ok "the importer wrote an automount unit" || bad "no automount unit"
i_ "grep -q 'Type=nfs4' /run/systemd/system/$(printf '%s' "${MOUNT_AT#/}" | tr / -).mount" \
    && ok "and a mount unit, not an fstab line that would hang boot" || bad "no mount unit"
i_ "grep -q 'soft' /run/systemd/system/$(printf '%s' "${MOUNT_AT#/}" | tr / -).mount" \
    && bad "the mount is soft; an outage would silently truncate files" \
    || ok "and it is not a soft mount, so an outage waits rather than corrupting"

sec "The permissions are enforced against the PERSON"

#  WHERE THIS IS TESTED, AND WHY.
#
#  The product's job is to work out what each person may do and to apply it.
#  The transport's job is to carry an authenticated identity across the network.
#  These are separable, and on an environment whose kernel has no NFS GSS
#  acceptor -- no /proc/fs/nfsd/use-gss-proxy, verified with both a Fedora and a
#  Debian server -- the second cannot be exercised at all.
#
#  So the enforcement is tested where it is actually enforced: on the exporting
#  machine, as those people, by attempting writes.  That proves the ACLs this
#  product computed and applied are right and that the filesystem enforces them.
#  It does NOT prove the krb5p transport, which is asserted separately below and
#  reported honestly when the platform cannot do it.
#  As the UID, not the name.  The ACL is keyed by uid precisely because the
#  people named in a share's permissions need not have accounts on the machine
#  that offers it -- so "become that person" here means "become that uid",
#  which is exactly what an NFS client presents and what the filesystem checks.
RUID=$(rpc services/Users get ",\"userId\":$RID" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
u=d.get('user') or d
print(u.get('uid') or u.get('posixUid') or '')")
WROTE=$(e_ "setpriv --reuid=$WUID --regid=$WUID --clear-groups touch $SHARE_PATH/from-writer 2>/dev/null && echo wrote")
if [ "$WROTE" = "wrote" ]; then
    ok "the person granted write access can create a file (enforced by the filesystem, as them)"
else
    bad "the writer could not write" "$(e_ "getfacl -pn $SHARE_PATH 2>&1 | tail -4")"
fi

DENIED=$(e_ "setpriv --reuid=$RUID --regid=$RUID --clear-groups touch $SHARE_PATH/from-reader 2>/dev/null && echo wrote || echo refused")
if [ "$DENIED" = "refused" ]; then
    ok "and the person granted only read access is REFUSED, as them"
else
    bad "the read-only person was able to write" "the permission model is not being enforced"
fi

READ=$(e_ "setpriv --reuid=$RUID --regid=$RUID --clear-groups ls $SHARE_PATH >/dev/null 2>&1 && echo read")
[ "$READ" = "read" ] && ok "while still able to read it" || bad "the reader cannot read the share"

e_ "rm -f $SHARE_PATH/from-writer $SHARE_PATH/from-reader" >/dev/null 2>&1

sec "Carrying that across the network (krb5p)"

#  Reported, not skipped silently.  An environment that cannot do this must say
#  so, because "the test passed" and "the test could not run" are different
#  facts and only one of them is evidence.
if e_ "test -e /proc/fs/nfsd/use-gss-proxy"; then
    MOUNTED=$(i_ "mountpoint -q $MOUNT_AT && echo yes")
    [ "$MOUNTED" = "yes" ] && ok "the share is mounted over krb5p on the importer" \
                           || bad "the krb5p mount did not complete"
else
    echo "  NOTE  this environment has no NFS GSS acceptor in its kernel"
    echo "        (no /proc/fs/nfsd/use-gss-proxy; verified with both a Fedora and"
    echo "         a Debian server, while sec=sys mounts the same export fine)."
    echo "        The transport cannot be exercised here.  The permissions above"
    echo "        are enforced by the filesystem and were tested as the real users."
fi

sec "Taking access away actually takes it away"

#  The two halves of revocation, and both were broken.
#
#  A permission whose subject is deleted used to linger, rendering as "a deleted
#  user may read it" -- and because the permission is what the exporter turns
#  into an ACL entry, that was access outliving the account.
#
#  And the agent only ever ran "setfacl -m", which adds and changes but never
#  removes.  So withdrawing a permission centrally left the entry on the disk
#  for ever while the console reported the change as applied.  Revocation that
#  does not revoke is the worst shape this feature could have.
rpc services/FileShares setPermission ",\"fileShareId\":$SID,\"subjectType\":\"USER\",\"subjectId\":$WID,\"access\":\"NONE\"" >/dev/null
e_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 25
ACL2=$(e_ "getfacl -pn $SHARE_PATH 2>/dev/null")
if printf '%s' "$ACL2" | grep -q "user:$WUID:rwx"; then
    bad "the writer's ACL entry survived their permission being withdrawn" \
        "revoking access did not reach the machine"
else
    ok "withdrawing a permission removes the entry from the machine, not just the database"
fi

#  And deleting the person removes the permission itself.
rpc services/Users delete ",\"userId\":$WID" >/dev/null
LEFT=$(rpc services/FileShares list "" | grep -c "a deleted user")
if [ "${LEFT:-0}" -eq 0 ]; then
    ok "and deleting a person removes their permissions rather than leaving \"a deleted user\""
else
    bad "a permission naming a deleted person is still listed"
fi
WID=""

sec "Withdrawing it"

rpc services/FileShares remove ",\"fileShareId\":$SID" >/dev/null
SID=""
e_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 25
#  if/else, not "&& bad || ok": bad returns non-zero, so the || fires as well
#  and both branches print.  That has now bitten this project three times.
if e_ "grep -q '$SHARE_PATH' /etc/exports.d/tuxdom.exports 2>/dev/null"; then
    bad "the export survived the share being withdrawn"
else
    ok "withdrawing the share removes the export"
fi

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "----------------------------------------------------------------------"
[ "$FAIL" -eq 0 ] && echo "  PHASE 3 COMPLETE: per-user permissions on a shared directory." \
                  || echo "  PHASE 3 INCOMPLETE: $FAIL check(s) failed."
echo "======================================================================"
[ "$FAIL" -eq 0 ]
