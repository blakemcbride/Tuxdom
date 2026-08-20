#!/usr/bin/env bash
#
# The server's own files and tables go wrong.
#
# Three rows of docs/failure-matrix.md were written down and never demonstrated.
# All three are about the server failing safely rather than quietly:
#
#   - the TLS certificate file is missing, so the server cannot prove its
#     identity to a joining computer and must refuse to enrol it;
#   - the policy signing key file is malformed, and the server must refuse
#     rather than generate a new one -- generating would invalidate every
#     enrolled computer at once, and it would do it silently;
#   - the audit table cannot be written, and the operation must proceed anyway,
#     because an administrator who cannot disable a compromised account because
#     the audit table is full is worse off than one with a gap in the trail.
#
# The third is the only place in this system where losing a record is the
# correct answer, so it is worth proving that the record is actually lost
# loudly -- the exception is logged with the event type, not swallowed.
#
# Usage:  tests/vm/server-faults-test.sh [server-ip]
#
set -uo pipefail

SERVER="${1:-192.168.122.70}"
KEY="${TUX_DEMO_KEY:-/tmp/sd-phase7/demo_key}"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

s_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$SERVER" "$@"; }

CERT=$(s_ "sed -n 's/^[[:space:]]*TlsCertificateFile[[:space:]]*=[[:space:]]*//p' /etc/tuxdom/server.ini | head -1" 2>/dev/null)
SKEY=$(s_ "sed -n 's/^[[:space:]]*PolicySigningKeyFile[[:space:]]*=[[:space:]]*//p' /etc/tuxdom/server.ini | head -1" 2>/dev/null)
DB=$(s_   "sed -n 's/^[[:space:]]*DatabaseName[[:space:]]*=[[:space:]]*//p' /etc/tuxdom/server.ini | head -1" 2>/dev/null | tr -d '"')

#  The server runs as tuxdom, so ownership is part of "put it back".
#  Backing up as root and restoring with mv leaves the file root-owned; the
#  server then cannot read its own signing key, and until this test taught
#  status to notice, that looked exactly like a healthy server.
SKEY_OWNER=$(s_ "stat -c '%U:%G' $SKEY" 2>/dev/null)

#  Everything this test breaks, it puts back -- including on the way out of a
#  failure.  A half-restored server is a worse outcome than an untested row.
BACKUP_DIR=/var/backups/tuxdom

restore_all() {
    s_ "rm -f $BACKUP_DIR/BALLAST
        mountpoint -q $BACKUP_DIR && umount $BACKUP_DIR
        sed -i 's|^TlsCertificateFile *=.*|TlsCertificateFile = $CERT|' /etc/tuxdom/server.ini
        test -f ${SKEY}.sdbak && { mv -f ${SKEY}.sdbak $SKEY; chown $SKEY_OWNER $SKEY; chmod 600 $SKEY; }
        sudo -u postgres psql -d $DB -c 'ALTER TABLE IF EXISTS audit_event_tux_hidden RENAME TO audit_event' >/dev/null 2>&1
        systemctl restart tuxdom-server" >/dev/null 2>&1
    sleep 20
}
trap restore_all EXIT

wait_up() {
    local i
    for i in $(seq 1 30); do
        [ "$(s_ "curl -sk -o /dev/null -w '%{http_code}' --max-time 5 -X POST https://127.0.0.1:8443/rest -d '{}'" 2>/dev/null)" = "200" ] && return 0
        sleep 3
    done
    return 1
}

# The enrollment endpoint is the honest probe for the certificate row: it is the
# only caller that reaches the certificate check, and the check runs before the
# code is looked up on purpose.
enroll_attempt() {
    s_ "curl -sk --max-time 15 -X POST https://127.0.0.1:8443/api/v1/enroll \
        -H 'Content-Type: application/json' \
        -d '{\"enrollmentCode\":\"AAAA-BBBB-CCCC\",\"hostname\":\"probe\",\"machinePublicKey\":\"AAAA\",\"certDigest\":\"deadbeef\",\"clientNonce\":\"n\",\"clientTag\":\"t\"}'" 2>/dev/null
}

echo "======================================================================"
echo "  The server's own files and tables go wrong  ($SERVER)"
echo "======================================================================"
echo "  certificate:  $CERT"
echo "  signing key:  $SKEY"
echo "  database:     $DB"

[ -n "$CERT" ] && [ -n "$SKEY" ] && [ -n "$DB" ] \
    || { echo; echo "could not read /etc/tuxdom/server.ini -- is this an installed server?"; exit 1; }

# ---------------------------------------------------------------- baseline
sec "Before: the server is healthy"
wait_up && ok "the console answers" || { bad "the server is not answering to begin with"; exit 1; }

#  The probe reports a certificate digest that is not this server's, so a
#  healthy server refuses it at the binding step and never looks at the code.
#  That is the answer to check for -- and it is a different answer from the one
#  a server that cannot verify its OWN certificate gives, which is the whole
#  point of the section below.
BASE_ENROLL=$(enroll_attempt)
printf '%s' "$BASE_ENROLL" | grep -qi "served a different TLS certificate" \
    && ok "a healthy server refuses a mismatched certificate digest, naming interception" \
    || bad "unexpected baseline enrollment response" "$(printf '%s' "$BASE_ENROLL" | head -c 200)"

# ---------------------------------------------------------------- certificate
sec "The TLS certificate file is missing"

#  Point the setting at a file that is not there, rather than removing the
#  certificate: Tomcat serves TLS from that same file, so removing it stops the
#  server answering at all and proves nothing about enrollment.  A setting that
#  no longer matches the served certificate is also the realistic mistake --
#  server.ini says so itself, next to the setting.
s_ "sed -i 's|^TlsCertificateFile *=.*|TlsCertificateFile = /var/lib/tuxdom-server/tls/not-here.crt|' /etc/tuxdom/server.ini && systemctl restart tuxdom-server" >/dev/null 2>&1
sleep 22
wait_up || bad "the server stopped answering; it should still serve, only refuse to enrol"

OUT=$(enroll_attempt)
printf '%s' "$OUT" | grep -qi "cannot verify its own TLS certificate" \
    && ok "enrollment is refused, and the reason names the server's own certificate" \
    || bad "enrollment did not report the certificate problem" "$(printf '%s' "$OUT" | head -c 220)"
printf '%s' "$OUT" | grep -qi "TlsCertificateFile" \
    && ok "and it names the setting to fix" \
    || bad "the message does not say what to set"
#  The ordering claim from the threat model: the certificate binding is checked
#  BEFORE the code, so a man in the middle learns nothing about whether a code
#  was valid.  With the certificate gone, a bogus code must NOT be reported as
#  a bogus code -- the certificate answer has to come first.
printf '%s' "$OUT" | grep -qi "enrollment code" \
    && bad "the code was evaluated despite the certificate check failing" \
    || ok "the code was never evaluated -- the certificate check really does come first"

s_ "sed -i 's|^TlsCertificateFile *=.*|TlsCertificateFile = $CERT|' /etc/tuxdom/server.ini && systemctl restart tuxdom-server" >/dev/null 2>&1
sleep 22
wait_up && ok "the server recovers when the certificate is restored" || bad "the server did not recover"
#  Back to blaming the client's certificate rather than its own -- the two
#  diagnoses must not be confused, because they send an administrator to
#  entirely different places.
printf '%s' "$(enroll_attempt)" | grep -qi "served a different TLS certificate" \
    && ok "and it goes back to judging the client's certificate, not its own" \
    || bad "enrollment did not return to normal"

# ---------------------------------------------------------------- signing key
sec "The policy signing key file is malformed"

BEFORE=$(s_ "md5sum $SKEY | cut -d' ' -f1" 2>/dev/null)
PUB_BEFORE=$(s_ "grep -o '^public=.*' $SKEY" 2>/dev/null)
s_ "cp $SKEY ${SKEY}.sdbak && printf 'private=this-half-only\n' > $SKEY && systemctl restart tuxdom-server" >/dev/null 2>&1
sleep 22

LOG=$(s_ "journalctl -u tuxdom-server --since '-2 min' --no-pager 2>/dev/null | tail -60" 2>/dev/null)
printf '%s' "$LOG" | grep -qi "malformed" \
    && ok "the server reports the key file as malformed" \
    || bad "nothing in the log says the key is malformed" "$(printf '%s' "$LOG" | tail -3)"
printf '%s' "$LOG" | grep -qi "restore it from backup\|invalidates every enrolled computer" \
    && ok "and says what it costs to get this wrong" \
    || bad "the message does not warn about re-enrollment"

#  The security claim, and the only one that really matters here.
AFTER=$(s_ "md5sum $SKEY | cut -d' ' -f1" 2>/dev/null)
[ "$AFTER" = "$(s_ "md5sum $SKEY | cut -d' ' -f1" 2>/dev/null)" ] 2>/dev/null
if [ "$(s_ "grep -c '^private=this-half-only' $SKEY" 2>/dev/null | tr -d ' ')" = "1" ]; then
    ok "the malformed file was NOT replaced -- no new key was generated behind the administrator's back"
else
    bad "the malformed key file was overwritten; a new key may have been generated" \
        "this would invalidate every enrolled computer"
fi

s_ "mv -f ${SKEY}.sdbak $SKEY && chown $SKEY_OWNER $SKEY && chmod 600 $SKEY && systemctl restart tuxdom-server" >/dev/null 2>&1
sleep 22
wait_up && ok "the server recovers when the key is restored" || bad "the server did not recover"
[ "$(s_ "md5sum $SKEY | cut -d' ' -f1" 2>/dev/null)" = "$BEFORE" ] \
    && ok "and it is the ORIGINAL key, so enrolled computers still verify their policy" \
    || bad "the restored key is not the original"
[ "$(s_ "grep -o '^public=.*' $SKEY" 2>/dev/null)" = "$PUB_BEFORE" ] \
    && ok "the public half is unchanged" || bad "the public half changed"

# ---------------------------------------------------------------- audit table
sec "The audit table cannot be written"

#  Probed through a refused enrollment rather than a console call.  A refused
#  enrollment writes an ENROLL_FAILED row, so it exercises exactly the wrapped
#  Audit.log this row is about, and it needs no console password -- which the
#  first-admin-password.txt file no longer matches once anyone has changed it.
#
#  The rate limiter allows three free failures per address and lives in memory,
#  so this restart also buys the three attempts below.
s_ "systemctl restart tuxdom-server" >/dev/null 2>&1
sleep 22
wait_up || bad "the server did not come back before the audit section"

count_audit() { s_ "sudo -u postgres psql -tAd $DB -c 'select count(*) from audit_event'" 2>/dev/null | tr -d ' '; }

A0=$(count_audit)
#  Kept as the baseline answer for the comparison below.  It also has to be the
#  same call, because the rate limiter allows only three free failures.
NORMAL_BODY=$(enroll_attempt)
sleep 2
A1=$(count_audit)
if [ -n "$A0" ] && [ -n "$A1" ] && [ "$A1" -gt "$A0" ]; then
    ok "a refused enrollment is normally audited ($A0 -> $A1)"
else
    bad "a refused enrollment was not audited, so this section cannot test anything" "before=$A0 after=$A1"
fi

s_ "sudo -u postgres psql -d $DB -c 'ALTER TABLE audit_event RENAME TO audit_event_tux_hidden'" >/dev/null 2>&1
if [ "$(s_ "sudo -u postgres psql -tAd $DB -c \"select to_regclass('audit_event') is null\"" 2>/dev/null | tr -d ' ')" = "t" ]; then
    ok "the audit table is unreachable"
else
    bad "could not hide the audit table; the rest of this section would prove nothing"
fi

#  Compared with the same call made a moment ago, rather than against a fixed
#  string: the point of the row is that losing the audit record changes nothing
#  the caller can see.
OUT=$(enroll_attempt)
if [ "$OUT" = "$NORMAL_BODY" ] && printf '%s' "$OUT" | grep -q '"ok":false'; then
    ok "the operation answers exactly as before -- fail safe, not fail closed"
else
    bad "the answer changed once auditing failed" "$(printf '%s' "$OUT" | head -c 200)"
fi

sleep 2
LOG2=$(s_ "journalctl -u tuxdom-server --since '-3 min' --no-pager 2>/dev/null | tail -60" 2>/dev/null)
printf '%s' "$LOG2" | grep -qi "could not write audit event" \
    && ok "and the lost record is logged loudly, naming the event type" \
    || bad "nothing in the log reports the missing audit record" "$(printf '%s' "$LOG2" | grep -i 'audit\|ERROR' | tail -2)"

s_ "sudo -u postgres psql -d $DB -c 'ALTER TABLE audit_event_tux_hidden RENAME TO audit_event'" >/dev/null 2>&1
ok "the audit table is restored"

A2=$(count_audit)
enroll_attempt >/dev/null 2>&1
sleep 2
A3=$(count_audit)
if [ -n "$A2" ] && [ -n "$A3" ] && [ "$A3" -gt "$A2" ]; then
    ok "auditing resumes on its own, with nothing restarted ($A2 -> $A3)"
else
    bad "auditing did not resume" "before=$A2 after=$A3"
fi

# ---------------------------------------------------------------- no room
sec "There is no room left for a backup"

#  The backup directory gets its own small filesystem rather than the machine's
#  disk being filled: what matters is that the backup has nowhere to go, and
#  filling a running server's root filesystem tests PostgreSQL and journald as
#  much as it tests this.  The failure lands on the backup, which is the one
#  thing you need working on the day everything else is not.
BEFORE_COUNT=$(s_ "ls -1 $BACKUP_DIR/*.backup 2>/dev/null | wc -l" 2>/dev/null | tr -d ' ')

s_ "mkdir -p $BACKUP_DIR
    mount -t tmpfs -o size=1M tmpfs $BACKUP_DIR
    chmod 0700 $BACKUP_DIR
    dd if=/dev/zero of=$BACKUP_DIR/BALLAST bs=4k 2>/dev/null" >/dev/null 2>&1

FREE=$(s_ "df --output=avail -k $BACKUP_DIR | tail -1" 2>/dev/null | tr -d ' ')
[ "${FREE:-9999}" -lt 64 ] && ok "the backup directory has no room left (${FREE}K)" \
                           || bad "could not fill the backup directory" "${FREE}K free"

OUT=$(s_ "tuxdom-server status 2>&1" 2>&1)
printf '%s' "$OUT" | grep -qE "Disk space: *(CRITICAL|LOW)" \
    && ok "status reports the disk rather than calling it OK" \
    || bad "status does not notice a full backup directory" "$(printf '%s' "$OUT" | grep -i 'disk')"
printf '%s' "$OUT" | grep -q "$BACKUP_DIR" \
    && ok "and names the directory that is full" || bad "status does not say where"

OUT=$(s_ "tuxdom-server backup 2>&1" 2>&1)
RC=$?
[ "$RC" -ne 0 ] && ok "backup fails rather than reporting a success it did not achieve" \
                || bad "backup claimed to succeed with no room"

AFTER_COUNT=$(s_ "ls -1 $BACKUP_DIR/*.backup 2>/dev/null | wc -l" 2>/dev/null | tr -d ' ')
#  A truncated file with a .backup name is worse than no file: it is what
#  someone reaches for on the worst day of their year.
[ "${AFTER_COUNT:-0}" -le "${BEFORE_COUNT:-0}" ] \
    && ok "and leaves no half-written file wearing a .backup name" \
    || bad "a partial backup was left behind" "before=$BEFORE_COUNT after=$AFTER_COUNT"

OUT=$(s_ "tuxdom-server upgrade 2>&1" 2>&1)
printf '%s' "$OUT" | grep -qiE "space|disk" \
    && ok "upgrade refuses to start, naming the space" \
    || bad "upgrade did not refuse with no room for the backup it takes first" \
           "$(printf '%s' "$OUT" | head -3)"

wait_up && ok "and the server keeps serving throughout" || bad "the server stopped serving"

s_ "rm -f $BACKUP_DIR/BALLAST; mountpoint -q $BACKUP_DIR && umount $BACKUP_DIR" >/dev/null 2>&1
OUT=$(s_ "tuxdom-server backup 2>&1" 2>&1)
[ $? -eq 0 ] && ok "freeing the space is all it takes -- a backup succeeds again" \
             || bad "backup did not recover" "$(printf '%s' "$OUT" | tail -3)"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
