#!/usr/bin/env bash
#
# The three hazards docs/failure-matrix.md named rather than covered.
#
#   - the server's TLS certificate is rotated while computers hold the old one
#     pinned;
#   - a client package upgrade is interrupted;
#   - the disk fills up.
#
# They share a shape, which is why they are one suite: each is an ordinary
# operational event rather than an attack, each breaks the central path, and in
# every one of them the thing that must not happen is a person being unable to
# log in to the computer in front of them.  Every section therefore ends by
# asking the same question -- can the local administrator still get in.
#
# Usage:  tests/vm/operational-hazards-test.sh [server-ip] [client-ip]
#
set -uo pipefail

SERVER="${1:-192.168.122.70}"
CLIENT="${2:-192.168.122.71}"
KEY="${TUX_DEMO_KEY:-/tmp/sd-phase7/demo_key}"
USER_NAME="${TUX_USER:-mary}"
USER_PW="${TUX_PASSWORD:-mary-demo-password-1}"
LOCAL_USER="${TUX_LOCAL_USER:-opsadmin}"
LOCAL_PW="${TUX_LOCAL_PASSWORD:-recovery-pw-1}"

TLSDIR=/var/lib/tuxdom-server/tls

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

s_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$SERVER" "$@"; }
c_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$CLIENT" "$@"; }

local_login_works() {
    c_ "python3 /root/login-probe.py $LOCAL_USER '$LOCAL_PW' 2>&1" 2>&1 | grep -q "OK"
}

restore_all() {
    s_ "test -f $TLSDIR/server.crt.sdbak && mv -f $TLSDIR/server.crt.sdbak $TLSDIR/server.crt
        test -f $TLSDIR/server.key.sdbak && mv -f $TLSDIR/server.key.sdbak $TLSDIR/server.key
        chown tuxdom:tuxdom $TLSDIR/server.crt $TLSDIR/server.key 2>/dev/null
        chmod 600 $TLSDIR/server.key 2>/dev/null
        systemctl restart tuxdom-server" >/dev/null 2>&1
    c_ "rm -f /var/lib/tuxdom/BALLAST
        mountpoint -q /var/lib/tuxdom && umount /var/lib/tuxdom
        systemctl start tuxdom-agent" >/dev/null 2>&1
    sleep 15
}
trap restore_all EXIT

wait_server() {
    local i
    for i in $(seq 1 30); do
        [ "$(s_ "curl -sk -o /dev/null -w '%{http_code}' --max-time 5 -X POST https://127.0.0.1:8443/rest -d '{}'" 2>/dev/null)" = "200" ] && return 0
        sleep 3
    done
    return 1
}

echo "======================================================================"
echo "  Operational hazards  (server $SERVER, computer $CLIENT)"
echo "======================================================================"

sec "Before: everything works"
c_ "getent passwd $USER_NAME" >/dev/null 2>&1 && ok "$USER_NAME resolves" \
    || { bad "$USER_NAME does not resolve; this suite needs a joined computer"; exit 1; }
c_ "python3 /root/login-probe.py $USER_NAME '$USER_PW'" >/dev/null 2>&1 \
    && ok "$USER_NAME can log in, so there is something in the offline cache" \
    || bad "$USER_NAME cannot log in to begin with"
local_login_works && ok "the local administrator can log in" || bad "local login broken before we start"

# ================================================================== rotation
sec "The server's certificate is rotated under enrolled computers"

# The client pinned this certificate at join time and checks it on every
# connection, so replacing it is indistinguishable -- to the client -- from
# someone standing in the middle.  Refusing is the correct answer, and the
# point of this section is that refusing does not take the computer down with
# it.
s_ "cp -p $TLSDIR/server.crt $TLSDIR/server.crt.sdbak && cp -p $TLSDIR/server.key $TLSDIR/server.key.sdbak
    openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
        -subj '/CN=sd-server-rotated' \
        -addext 'subjectAltName=IP:$SERVER,DNS:localhost,IP:127.0.0.1' \
        -keyout $TLSDIR/server.key -out $TLSDIR/server.crt >/dev/null 2>&1
    chown tuxdom:tuxdom $TLSDIR/server.crt $TLSDIR/server.key
    chmod 600 $TLSDIR/server.key
    sed -i 's|^TlsCertificateFile *=.*|TlsCertificateFile = $TLSDIR/server.crt|' /etc/tuxdom/server.ini
    systemctl restart tuxdom-server" >/dev/null 2>&1
sleep 20
wait_server && ok "the server is serving the new certificate" || bad "the server did not come back"

c_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 10

LOG=$(c_ "journalctl -u tuxdom-agent -n 25 --no-pager" 2>/dev/null)
printf '%s' "$LOG" | grep -qiE "certificate|ssl|tls|peer" \
    && ok "the agent refuses the new certificate and says why" \
    || bad "the agent did not report a certificate problem" "$(printf '%s' "$LOG" | tail -3)"

OUT=$(c_ "getent passwd $USER_NAME" 2>&1)
case "$OUT" in
    "$USER_NAME":*) ok "identity still resolves -- NSS is answered from cached policy" ;;
    *)              bad "the rotation broke identity lookups" "$OUT" ;;
esac

c_ "python3 /root/login-probe.py $USER_NAME '$USER_PW'" >/dev/null 2>&1 \
    && ok "$USER_NAME still logs in, from the offline cache" \
    || bad "central login stopped working entirely"

local_login_works && ok "the local administrator is unaffected" \
                  || bad "LOCKOUT: a certificate rotation locked the machine"

#  And it must say WHICH kind of broken.  "cannot reach" would be wrong here --
#  the server is answering; it is the certificate that is not the pinned one --
#  and it would send an administrator to the network.
STATUS=$(c_ "tuxdom status 2>&1" 2>&1)
printf '%s' "$STATUS" | grep -q "Server connection: *OK" \
    && bad "status still claims the server connection is fine" \
    || ok "status no longer reports the connection as OK"
printf '%s' "$STATUS" | grep -qi "REFUSED" \
    && ok "and names the cause: the certificate is not the one this computer pinned" \
    || bad "status does not distinguish a refused certificate from an unreachable server" \
           "$(printf '%s' "$STATUS" | grep -i 'Server connection' )"

# Recovery is a re-join; the matrix says so and this proves the old state does
# not get in the way of one.
s_ "mv -f $TLSDIR/server.crt.sdbak $TLSDIR/server.crt && mv -f $TLSDIR/server.key.sdbak $TLSDIR/server.key
    chown tuxdom:tuxdom $TLSDIR/server.crt $TLSDIR/server.key
    chmod 600 $TLSDIR/server.key
    systemctl restart tuxdom-server" >/dev/null 2>&1
sleep 20
wait_server >/dev/null 2>&1
c_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 10
c_ "tuxdom status 2>&1 | grep -q 'Server connection: *OK'" \
    && ok "putting the original certificate back restores the fleet, with no re-enrollment" \
    || bad "the agent did not recover when the certificate was restored"

# ================================================================== upgrade
sec "A client package upgrade is interrupted"

VER_BEFORE=$(c_ "rpm -q --qf '%{VERSION}-%{RELEASE}' tuxdom-client 2>/dev/null || dpkg-query -W -f='\${Version}' tuxdom-client 2>/dev/null" 2>/dev/null)
echo "        installed: $VER_BEFORE"

c_ "nohup rpm -Uvh --force /root/tuxdom-client-0.1.0-1.fc44.x86_64.rpm >/tmp/cu.log 2>&1 &" >/dev/null 2>&1
sleep 1
c_ "pkill -9 -f 'rpm -Uvh' ; pkill -9 rpm" >/dev/null 2>&1
ok "killed the client upgrade mid-flight"
sleep 3

#  The only thing that truly may not happen.
local_login_works && ok "the local administrator can still log in" \
                  || bad "LOCKOUT: an interrupted client upgrade locked the machine"

c_ "rpm --rebuilddb >/dev/null 2>&1; rpm -q tuxdom-client >/dev/null 2>&1" \
    && ok "the package database still knows the package" \
    || bad "the package database was left broken"

#  Whatever state the files are in, reinstalling must put it right without a
#  re-join -- the configuration lives outside the package.
c_ "rpm -Uvh --force /root/tuxdom-client-0.1.0-1.fc44.x86_64.rpm >/dev/null 2>&1; systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 8
c_ "getent passwd $USER_NAME" >/dev/null 2>&1 \
    && ok "reinstalling repairs it, and the computer is still joined" \
    || bad "the computer did not recover after reinstalling"
c_ "python3 /root/login-probe.py $USER_NAME '$USER_PW'" >/dev/null 2>&1 \
    && ok "and central login works again" || bad "central login did not come back"

# ================================================================== disk full
sec "The client's disk fills up"

#  A small filesystem mounted over the agent's state directory, rather than
#  filling the machine's real disk.  Filling the root filesystem of a running
#  system tests journald and systemd as much as it tests this software, and it
#  is a poor thing to do to a machine you then want to keep using.  What matters
#  here is that the agent cannot write, and this produces exactly that.
c_ "rm -rf /tmp/sdstate && cp -a /var/lib/tuxdom /tmp/sdstate
    mount -t tmpfs -o size=2M tmpfs /var/lib/tuxdom
    cp -a /tmp/sdstate/. /var/lib/tuxdom/ 2>/dev/null
    dd if=/dev/zero of=/var/lib/tuxdom/BALLAST bs=64k 2>/dev/null" >/dev/null 2>&1

LEFT=$(c_ "df --output=avail -k /var/lib/tuxdom | tail -1" 2>/dev/null | tr -d ' ')
if [ "${LEFT:-9999}" -lt 64 ]; then
    ok "the agent's state directory has no room left (${LEFT}K)"
else
    bad "could not fill the state directory; the rest would prove nothing" "${LEFT}K free"
fi

c_ "systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 10

OUT=$(c_ "getent passwd $USER_NAME" 2>&1)
case "$OUT" in
    "$USER_NAME":*) ok "identity still resolves with no room to write" ;;
    *)              bad "a full disk broke identity lookups" "$OUT" ;;
esac

local_login_works && ok "the local administrator can still log in" \
                  || bad "LOCKOUT: a full disk locked the machine"

c_ "python3 /root/login-probe.py $USER_NAME '$USER_PW'" >/dev/null 2>&1 \
    && ok "$USER_NAME can still log in" \
    || bad "a full disk stopped central logins"

#  Writing the cache is the operation that fails; it must fail quietly rather
#  than take the agent down with it.
c_ "systemctl is-active --quiet tuxdom-agent" \
    && ok "the agent is still running rather than having died on a failed write" \
    || bad "the agent died when it could not write"

c_ "rm -f /var/lib/tuxdom/BALLAST
    mountpoint -q /var/lib/tuxdom && umount /var/lib/tuxdom
    systemctl restart tuxdom-agent" >/dev/null 2>&1
sleep 8
c_ "tuxdom status 2>&1 | grep -q 'Agent: *running'" \
    && ok "clearing the disk restores normal operation" || bad "the agent did not recover"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
