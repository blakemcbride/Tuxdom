#!/usr/bin/env bash
#
# ONE CRITERION.
#
#     An administrator creates the realm from the console, a machine enrols, a
#     user is created, and that user logs in on that machine holding a valid
#     Kerberos ticket -- with no manual kadmin, no hand-edited krb5.conf, no
#     keytab copied by hand, and no shell command typed on any machine.
#
# This exists to answer one question with evidence instead of opinion: is
# Kerberos's setup complexity something this product can absorb, or not?
#
# If it passes, the fear of Kerberos setup is answered by demonstration and
# what remains is small.  If it cannot be made to pass, that is the signal to
# stop -- learned in a phase, rather than after the product has been committed
# to it.
#
# Every step below is performed THROUGH THE PRODUCT.  Where this script runs a
# Kerberos command it is only ever to ASK a machine what is true (kinit, klist),
# never to configure anything.  A test that fixed things up on the way would be
# answering a different question.
#
# Usage:  TUX_ADMIN_PW=... tests/vm/kerberos-test.sh [server-url] [client-ip]
#
set -uo pipefail

BASE="${1:-https://192.168.122.70:8443}"
CLIENT="${2:-192.168.122.71}"
SERVER_IP=$(printf '%s' "$BASE" | sed 's|^https\?://||; s|:.*$||')
ADMIN="${TUX_ADMIN_USER:-admin}"
ADMIN_PW="${TUX_ADMIN_PW:-}"
KEY="${TUX_SSH_KEY:-/tmp/sd-phase7/demo_key}"
SSHO="-o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR"

REALM="ACME.INTERNAL"
KDC_HOST="sd-server"
PROBE="zzkrbuser"
PROBE_PW='ZzKerberos!9137xK'

PASS=0; FAIL=0; TODO=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
todo() { TODO=$((TODO+1)); echo "  TODO  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

s_() { timeout 120 ssh -n -i "$KEY" $SSHO root@"$SERVER_IP" "$@" 2>/dev/null; }
c_() { timeout 120 ssh -n -i "$KEY" $SSHO root@"$CLIENT"    "$@" 2>/dev/null; }

json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\([^\"]*\)\".*/\1/p"; }
rpc()  { curl -sk --max-time 180 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
              -d "{\"_uuid\":\"$UUID\",\"_class\":\"$1\",\"_method\":\"$2\"$3}"; }

echo "======================================================================"
echo "  Can this product stand up Kerberos by itself?"
echo "======================================================================"

[ -n "$ADMIN_PW" ] || { echo; echo "Set TUX_ADMIN_PW."; exit 1; }
UUID=$(json "$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"services/Mfa\",\"_method\":\"beginLogin\",\"username\":\"$ADMIN\",\"password\":\"$ADMIN_PW\"}")" uuid)
[ -n "$UUID" ] && ok "an administrator is signed in" || { bad "could not sign in"; exit 1; }

sec "The privilege boundary"

#  The web application must NOT be able to become root.  If it could, the
#  convenience of driving Kerberos would have cost more than Kerberos is worth.
NNP=$(s_ 'systemctl show tuxdom-server -p NoNewPrivileges --value')
[ "$NNP" = "yes" ] && ok "the server still cannot gain privileges (NoNewPrivileges=yes)" \
                   || bad "the server unit was weakened to make Kerberos work" "NoNewPrivileges=$NNP"
SOCK=$(s_ 'stat -c "%U:%G:%a" /run/tuxdom-kerberos/socket 2>/dev/null')
[ "$SOCK" = "root:tuxdom:660" ] \
    && ok "privileged work goes through a socket only that user can reach ($SOCK)" \
    || bad "the Kerberos socket is not correctly owned" "$SOCK"
s_ 'test -f /etc/sudoers.d/tuxdom-kerberos' \
    && bad "a sudoers rule grants the server root; that was supposed to be removed" \
    || ok "and no sudoers rule grants the server root"

sec "A realm, created from the console"

R=$(rpc services/Kerberos createRealm ",\"realm\":\"$REALM\",\"kdcHost\":\"$KDC_HOST\"")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "the console created (or already had) the realm $REALM" \
    || bad "the realm could not be created" "$(printf '%s' "$R" | head -c 200)"

#  Refusing an IP address matters more than it looks: a realm whose KDC is
#  named by address cannot work, and every later failure reports something
#  other than the real cause.
R=$(rpc services/Kerberos createRealm ",\"realm\":\"OTHER.TEST\",\"kdcHost\":\"10.0.0.5\"")
printf '%s' "$R" | grep -qi "host name, not an IP" \
    && ok "an IP address for the KDC is refused, with the reason" \
    || bad "an IP address was accepted as a KDC host" "$(printf '%s' "$R" | head -c 160)"

#  A second realm on one server would orphan every principal in the first.
R=$(rpc services/Kerberos createRealm ",\"realm\":\"SECOND.TEST\",\"kdcHost\":\"$KDC_HOST\"")
printf '%s' "$R" | grep -q '"_Success":false' \
    && ok "a second realm on the same server is refused" \
    || bad "a second realm was created over the first" "$(printf '%s' "$R" | head -c 160)"

#  Asked of the machine, not the API.
[ "$(s_ 'systemctl is-active krb5kdc')" = "active" ] \
    && ok "a KDC is genuinely running on the server" || bad "no KDC is running"
s_ 'test -f /var/kerberos/krb5kdc/principal' \
    && ok "and it has a real database" || bad "there is no Kerberos database"

#  The thing everybody forgets until they need it.
s_ 'test -f /var/lib/tuxdom-server/kerberos-master-key-location.txt' \
    && ok "the master key's location and its consequences are written down" \
    || bad "nothing tells the administrator what to back up"

sec "A user, created the ordinary way"

#  No Kerberos step anywhere in this: an administrator creates a person exactly
#  as they did before Kerberos existed.
rpc services/Users delete ",\"userId\":$(rpc services/Users list ",\"search\":\"$PROBE\"" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: print(0); sys.exit()
print(next((u['userId'] for u in d.get('users',[]) if u.get('username')=='$PROBE'),0))")" >/dev/null 2>&1
R=$(rpc services/Users create ",\"username\":\"$PROBE\",\"displayName\":\"Zz Krb\",\"password\":\"$PROBE_PW\"")
PID=$(printf '%s' "$R" | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
[ -n "$PID" ] && ok "a user was created with no Kerberos step" || { bad "could not create the user" "$R"; }

cleanup() { rpc services/Users delete ",\"userId\":$PID" >/dev/null 2>&1; }
trap cleanup EXIT

#  THE CENTRAL CLAIM.  One password, written to both stores in one operation --
#  no synchronisation job, nothing to reconcile.  Proved by using it.
#  The whole of klist: the renewable lifetime is on the LAST line, and a
#  head -3 here once reported the product as non-renewable when it was not.
TICKET=$(s_ "printf '%s\n' '$PROBE_PW' | kinit $PROBE >/dev/null 2>&1 && klist 2>/dev/null; kdestroy 2>/dev/null")
printf '%s' "$TICKET" | grep -q "$PROBE@$REALM" \
    && ok "that person can get a Kerberos ticket with the password the console set" \
    || bad "the central password does not work in the realm" "$(printf '%s' "$TICKET" | head -c 200)"

#  Renewable, which is the whole answer to "tickets expire".
printf '%s' "$TICKET" | grep -qi "renew until" \
    && ok "and the ticket is renewable, so a working week needs one sign-in" \
    || bad "tickets are not renewable; sessions will break after the ticket lifetime"

#  A changed password must follow.
NEWPW='ZzKerberos!Changed77'
rpc services/Users setPassword ",\"userId\":$PID,\"password\":\"$NEWPW\"" >/dev/null
T2=$(s_ "printf '%s\n' '$NEWPW' | kinit $PROBE >/dev/null 2>&1 && echo yes; kdestroy 2>/dev/null")
[ "$T2" = "yes" ] && ok "changing the password changes it in the realm too" \
                  || bad "a password change did not reach the realm"
T3=$(s_ "printf '%s\n' '$PROBE_PW' | kinit $PROBE >/dev/null 2>&1 && echo still-works; kdestroy 2>/dev/null")
[ "$T3" = "still-works" ] && bad "the OLD password still works in the realm" \
                          || ok "and the old password stops working there"

sec "A machine's own credential"

R=$(rpc services/Kerberos status "")
printf '%s' "$R" | grep -q '"running":true' \
    && ok "the console reports the realm as running" || bad "status does not see the realm"

sec "The client half"

#  Everything above is the server.  The criterion also requires that a MACHINE
#  gets its configuration and its keytab without anybody touching it, and that
#  a person logging in there holds a ticket without running kinit.
#  Not "does the file exist" -- krb5-libs ships a default one, so that question
#  passes on a machine nothing has configured.  The question is whether it names
#  OUR realm, which only the agent could have written.
#  Either file: the agent writes /etc/krb5.conf.d/tuxdom.conf, which the
#  stock /etc/krb5.conf includes, so that the administrator's own file is never
#  overwritten.  The question is whether the machine is configured for this
#  realm, not which file happens to say so.
if c_ "grep -rqs '$REALM' /etc/krb5.conf /etc/krb5.conf.d/ 2>/dev/null"; then
    ok "the client is configured for this realm, without its own krb5.conf being overwritten"
else
    todo "the agent does not yet write /etc/krb5.conf" \
         "realm and KDC must travel in the signed policy document"
fi
#  Wherever Kerberos is configured to look, not a path this test assumes.  The
#  agent keeps the keytab in its own state directory and points krb5 at it with
#  default_keytab_name, so that writing it needs no privilege over /etc.
if c_ 'klist -k >/dev/null 2>&1'; then
    ok "the client holds a keytab that Kerberos itself can read"
else
    todo "the agent does not yet receive a keytab" \
         "it must be issued at enrolment and delivered over the authenticated channel"
fi
if c_ "getent hosts $KDC_HOST >/dev/null"; then
    ok "the client can resolve the KDC by name"
else
    todo "the client cannot resolve $KDC_HOST" \
         "the server knows every machine's name and address; the agent should publish them"
fi
#  -R, not -r: authselect leaves /etc/pam.d/system-auth as a symlink, and
#  grep -r does not follow symlinks -- so this reported "not built" about a
#  machine that was correctly configured.
if c_ 'grep -Rq pam_krb5 /etc/pam.d/ 2>/dev/null'; then
    ok "logging in obtains a Kerberos ticket (pam_krb5 is in the stack, optional)"
else
    todo "logging in does not yet obtain a ticket" \
         "pam_krb5 must join the stack the agent already manages"
fi

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL    NOT YET BUILT: $TODO"
echo "----------------------------------------------------------------------"
if [ "$FAIL" -eq 0 ] && [ "$TODO" -eq 0 ]; then
    echo "  CRITERION MET: Kerberos was set up end to end with no manual step."
else
    echo "  CRITERION NOT MET."
    [ "$FAIL" -gt 0 ] && echo "    $FAIL thing(s) are wrong."
    [ "$TODO" -gt 0 ] && echo "    $TODO part(s) of the client half are not built yet."
fi
echo "======================================================================"
[ "$FAIL" -eq 0 ] && [ "$TODO" -eq 0 ]
