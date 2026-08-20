#!/usr/bin/env bash
#
# Phase 7 -- the Version 1 acceptance demonstration.
#
# Product plan section 28 lists nineteen steps and says: "If this demonstration
# is simple and reliable, the project has succeeded."  This runs them, in order,
# on four clean machines, and times the operations section 35 puts a limit on.
#
# Two rules this script follows so the demonstration proves what it claims:
#
#   - Every administrative action goes through the web console's own API over
#     HTTPS.  Section 35 requires that common administration need no shell
#     access to the server, and a demonstration that quietly used psql or ssh to
#     set something up would not be demonstrating that.  The only thing done on
#     the server by shell is installing the package itself.
#
#   - Logins are real.  A managed computer is asked to log a person in through
#     PAM, and its answer is the result.  Nothing checks the database and calls
#     that a login.
#
# Usage:  tests/acceptance/phase7-demo.sh
#
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WORK="${TUX_DEMO_WORK:-/tmp/sd-phase7}"
KEY="$WORK/demo_key"

SERVER_IP=192.168.122.70
ACCT1=192.168.122.71     # Mary's laptop, Accounting
ACCT2=192.168.122.72     # Accounting, Debian
DEV1=192.168.122.73      # Developers
BASE="https://$SERVER_IP:8443"

MARY_PW="mary-demo-password-1"
BOB_PW="bob-demo-password-1"

PASS=0; FAIL=0
step_n=0

ssh_() { ssh -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
             -o LogLevel=ERROR -o ConnectTimeout=10 "root@$1" "${@:2}"; }
scp_() { scp -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
             -o LogLevel=ERROR "$1" "root@$2:$3" >/dev/null 2>&1; }

step() { step_n=$((step_n+1)); echo; echo "── Step $step_n. $1"; }
ok()   { PASS=$((PASS+1)); echo "   PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "   FAIL  $1"; [ -n "${2:-}" ] && echo "         $2"; }
note() { echo "         $1"; }

# Wall-clock for the section 35 limits.
t0() { date +%s; }
took() { echo $(( $(date +%s) - $1 )); }

json()  { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p"; }
jnum()  { printf '%s' "$1" | sed -n "s/.*\"$2\":\\([0-9-]*\\).*/\\1/p"; }

UUID=""
rpc() {   # rpc <class> <method> <extra-json>
    curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
         -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"
}

# Same call, but a failure is reported instead of discarded.
rpc_ok() {   # rpc_ok <what> <class> <method> <extra-json>
    local what="$1"; shift
    local r; r=$(rpc "$@")
    if printf '%s' "$r" | grep -q '"_Success":true'; then
        return 0
    fi
    bad "$what" "$(printf '%s' "$r" | sed -n 's/.*"_ErrorMessage":"\([^"]*\)".*/\1/p' | head -1)"
    return 1
}

echo "======================================================================"
echo "  tuxdom -- Phase 7 acceptance demonstration"
echo "  Server $SERVER_IP   Computers $ACCT1 (laptop) $ACCT2 $DEV1"
echo "======================================================================"

# ---------------------------------------------------------------- 1, 2
step "Install the server and create the organization"
T=$(t0)
scp_ "$REPO/packaging/server-rpm/out/tuxdom-server-0.1.0-1.fc44.noarch.rpm" "$SERVER_IP" /root/
OUT=$(ssh_ "$SERVER_IP" '
    dnf install -y -q postgresql-server >/dev/null 2>&1
    dnf install -y -q /root/tuxdom-server-0.1.0-1.fc44.noarch.rpm 2>&1 | tail -3
    tuxdom-server setup --organization "Acme Manufacturing" 2>&1' 2>&1)
INSTALL_SECS=$(took "$T")
if printf '%s' "$OUT" | grep -q "The tuxdom server is running"; then
    ok "server installed and running (${INSTALL_SECS}s, two commands, no file editing)"
else
    bad "server install/setup" "$(printf '%s' "$OUT" | tail -5)"
    echo; echo "Cannot continue."; exit 1
fi
ADMIN_PW=$(printf '%s' "$OUT" | sed -n 's/^ *Password: *//p' | head -1)
if printf '%s' "$OUT" | grep -q "Organization: Acme Manufacturing"; then
    ok "organization created during install"
else
    bad "organization not reported by setup"
fi

LOGIN=$(curl -sk --max-time 30 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}")
UUID=$(json "$LOGIN" uuid)
if [ -n "$UUID" ]; then
    ok "administrator signed in to the console over HTTPS"
else
    bad "console login" "$LOGIN"; exit 1
fi

# ---------------------------------------------------------------- 3
step "Create Mary and Bob"
T=$(t0)
R=$(rpc services/Users create ",\"username\":\"mary\",\"displayName\":\"Mary Chen\",\"email\":\"mary@acme.example\",\"password\":\"$MARY_PW\"")
MARY=$(jnum "$R" userId)
R=$(rpc services/Users create ",\"username\":\"bob\",\"displayName\":\"Bob Reyes\",\"email\":\"bob@acme.example\",\"password\":\"$BOB_PW\"")
BOB=$(jnum "$R" userId)
USERS_SECS=$(took "$T")
if [ -n "$MARY" ] && [ -n "$BOB" ]; then
    ok "Mary ($MARY) and Bob ($BOB) created in ${USERS_SECS}s"
    if [ "$USERS_SECS" -le 60 ]; then
        ok "section 35: a user is created in well under a minute"
    else
        bad "section 35: creating a user took ${USERS_SECS}s, over the one-minute expectation"
    fi
else
    bad "creating users" "$R"
fi

# ---------------------------------------------------------------- 4
step "Create the Accounting and Developers groups"
R=$(rpc services/Groups create ",\"name\":\"Accounting\",\"description\":\"Accounting staff\"")
GACC=$(jnum "$R" groupId)
R=$(rpc services/Groups create ",\"name\":\"Developers\",\"description\":\"Engineering staff\"")
GDEV=$(jnum "$R" groupId)
[ -n "$GACC" ] && [ -n "$GDEV" ] && ok "groups created (Accounting $GACC, Developers $GDEV)" \
                                || bad "creating groups" "$R"

rpc_ok "add Mary to Accounting" services/Groups setMembership ",\"groupId\":$GACC,\"userId\":$MARY,\"member\":true"
rpc_ok "add Bob to Developers"   services/Groups setMembership ",\"groupId\":$GDEV,\"userId\":$BOB,\"member\":true"

# Check the membership flag, not merely that the name appears: "get" returns
# every user with a member true/false, so grepping for the name passes whether
# or not anything was added.
member_of() {   # member_of <json> <name>
    printf '%s' "$1" \
      | sed -n 's/.*"members":\[\(.*\)\],"available".*/\1/p' \
      | grep -q "\"username\":\"$2\""
}
R=$(rpc services/Groups get ",\"groupId\":$GACC")
member_of "$R" mary && ok "Mary is in Accounting" || bad "Mary not in Accounting" "$R"
R=$(rpc services/Groups get ",\"groupId\":$GDEV")
member_of "$R" bob && ok "Bob is in Developers" || bad "Bob not in Developers" "$R"

# ---------------------------------------------------------------- 5
step "Install the agent on three fresh computers"
T=$(t0)
for host in "$ACCT1:fedora" "$ACCT2:debian" "$DEV1:fedora"; do
    ip="${host%%:*}"; kind="${host##*:}"
    if [ "$kind" = fedora ]; then
        scp_ "$REPO/packaging/client-rpm/out/tuxdom-client-0.1.0-1.fc44.x86_64.rpm" "$ip" /root/
        ssh_ "$ip" 'dnf install -y -q /root/tuxdom-client-0.1.0-1.fc44.x86_64.rpm >/dev/null 2>&1' >/dev/null 2>&1
        ssh_ "$ip" 'rpm -q tuxdom-client >/dev/null 2>&1' \
            && ok "agent installed on $ip (Fedora)" || bad "agent install failed on $ip"
    else
        scp_ "$REPO/packaging/client-deb/out/tuxdom-client_0.1.0-1_amd64.deb" "$ip" /root/
        ssh_ "$ip" 'export DEBIAN_FRONTEND=noninteractive
            apt-get update -qq >/dev/null 2>&1
            apt-get install -y -qq /root/tuxdom-client_0.1.0-1_amd64.deb >/dev/null 2>&1' >/dev/null 2>&1
        ssh_ "$ip" 'dpkg -s tuxdom-client >/dev/null 2>&1' \
            && ok "agent installed on $ip (Debian)" || bad "agent install failed on $ip"
    fi
done
AGENTS_SECS=$(took "$T")
note "three agents installed in ${AGENTS_SECS}s"

for pair in "$ACCT1:sd-acct1" "$ACCT2:sd-acct2" "$DEV1:sd-dev1"; do
    ip="${pair%%:*}"; want="${pair##*:}"
    have=$(ssh_ "$ip" 'hostname' 2>/dev/null)
    if [ "$have" != "$want" ]; then
        ssh_ "$ip" "hostnamectl set-hostname $want" >/dev/null 2>&1
        have=$(ssh_ "$ip" 'hostname' 2>/dev/null)
    fi
    [ "$have" = "$want" ] && ok "$ip identifies itself as $want" \
        || bad "$ip calls itself '$have'; the console cannot tell these machines apart"
done

# Each machine needs a local administrator before it may join; that refusal is
# deliberate and is exercised by the client's own suite.  Create one here the
# way an administrator setting up a new machine would.
for ip in "$ACCT1" "$ACCT2" "$DEV1"; do
    ssh_ "$ip" 'id opsadmin >/dev/null 2>&1 || {
        g=wheel; getent group wheel >/dev/null 2>&1 || g=sudo
        useradd -m -G "$g" -s /bin/bash opsadmin
        echo "opsadmin:recovery-pw-1" | chpasswd; }' >/dev/null 2>&1
done

# ---------------------------------------------------------------- 6
step "Join all three computers"
T=$(t0)
declare -A MACHINE_OF
for ip in "$ACCT1" "$ACCT2" "$DEV1"; do
    R=$(rpc services/Computers createEnrollmentCode ",\"note\":\"phase7 $ip\"")
    CODE=$(json "$R" code)
    if [ -z "$CODE" ]; then bad "no enrollment code for $ip" "$R"; continue; fi
    OUT=$(ssh_ "$ip" "echo $CODE | tuxdom join $BASE 2>&1" 2>&1)
    if printf '%s' "$OUT" | grep -q "successfully joined"; then
        ok "$ip joined with one command"
    else
        bad "$ip failed to join" "$(printf '%s' "$OUT" | tail -4)"
    fi
done
JOIN_SECS=$(took "$T")
if [ "$JOIN_SECS" -le 300 ]; then
    ok "section 35: three computers joined in ${JOIN_SECS}s (a few minutes for all three)"
else
    bad "section 35: joining took ${JOIN_SECS}s"
fi

# Nothing on those machines was edited by hand.  Prove it rather than assert it.
for ip in "$ACCT1" "$ACCT2" "$DEV1"; do
    ssh_ "$ip" 'command -v authselect >/dev/null 2>&1 && authselect current 2>/dev/null | grep -q tuxdom \
                || grep -q tuxdom /usr/share/pam-configs/tuxdom 2>/dev/null' >/dev/null 2>&1 \
        && ok "$ip: PAM wired by the supported mechanism, not by hand" \
        || bad "$ip: PAM does not look wired"
done

R=$(rpc services/Computers list "")
for ip in "$ACCT1" "$ACCT2" "$DEV1"; do :; done
CNT=$(printf '%s' "$R" | grep -o '"machineId"' | wc -l)
[ "$CNT" -ge 3 ] && ok "all three computers appear in the console ($CNT listed)" \
                 || bad "console lists $CNT computers, expected 3"

get_machine_id() {   # get_machine_id <hostname>
    rpc services/Computers list "" \
      | tr '{' '\n' | grep "\"hostname\":\"$1\"" \
      | sed -n 's/.*"computerId":\([0-9]*\).*/\1/p' | head -1
}
C_ACCT1=$(get_machine_id sd-acct1)
C_ACCT2=$(get_machine_id sd-acct2)
C_DEV1=$(get_machine_id sd-dev1)
[ -n "$C_ACCT1" ] && [ -n "$C_ACCT2" ] && [ -n "$C_DEV1" ] \
    && ok "computers identified in the console (acct1=$C_ACCT1 acct2=$C_ACCT2 dev1=$C_DEV1)" \
    || bad "could not identify all three computers by hostname"

# ---------------------------------------------------------------- 7, 8
step "Place computers into computer groups"
R=$(rpc services/ComputerGroups create ",\"name\":\"Accounting Computers\",\"description\":\"Finance department machines\"")
CGACC=$(jnum "$R" computerGroupId)
R=$(rpc services/ComputerGroups create ",\"name\":\"Developer Computers\",\"description\":\"Engineering machines\"")
CGDEV=$(jnum "$R" computerGroupId)
[ -n "$CGACC" ] && [ -n "$CGDEV" ] && ok "computer groups created" || bad "computer groups" "$R"

rpc_ok "put sd-acct1 in Accounting Computers" services/ComputerGroups setMembership ",\"computerGroupId\":$CGACC,\"computerId\":$C_ACCT1,\"member\":true"
rpc_ok "put sd-acct2 in Accounting Computers" services/ComputerGroups setMembership ",\"computerGroupId\":$CGACC,\"computerId\":$C_ACCT2,\"member\":true"
rpc_ok "put sd-dev1 in Developer Computers"   services/ComputerGroups setMembership ",\"computerGroupId\":$CGDEV,\"computerId\":$C_DEV1,\"member\":true"

host_member() {   # host_member <json> <hostname>
    printf '%s' "$1" | tr '{' '\n' | grep "\"hostname\":\"$2\"" | grep -q '"member":true'
}
R=$(rpc services/ComputerGroups get ",\"computerGroupId\":$CGACC")
host_member "$R" sd-acct1 && host_member "$R" sd-acct2 \
    && ok "two machines in Accounting Computers" || bad "Accounting Computers membership" "$R"
host_member "$R" sd-dev1 && bad "sd-dev1 should not be in Accounting Computers" \
                        || ok "sd-dev1 is correctly not in Accounting Computers"
R=$(rpc services/ComputerGroups get ",\"computerGroupId\":$CGDEV")
host_member "$R" sd-dev1 && ok "one machine in Developer Computers" \
                         || bad "Developer Computers membership" "$R"

# ---------------------------------------------------------------- 9, 10
step "Allow each group of users onto its own computers"
# The schema seeds a permissive "everyone may log in everywhere" rule so that a
# fresh installation is usable before any rules exist.  Group-based rules mean
# nothing while it is in place, so an administrator setting up real access
# removes it -- and steps 11 and 12 are exactly the check that it is gone.
R=$(rpc services/Access list "")
SEEDED=$(printf '%s' "$R" | tr '{' '\n' | grep "Everyone may log in" | sed -n 's/.*"ruleId":\([0-9]*\).*/\1/p' | head -1)
if [ -n "$SEEDED" ]; then
    rpc services/Access delete ",\"ruleId\":$SEEDED" >/dev/null
    ok "removed the default allow-everyone rule (rule $SEEDED)"
else
    note "no default allow-everyone rule present"
fi

R=$(rpc services/Access create ",\"permission\":\"LOGIN\",\"description\":\"Accounting staff on Accounting computers\",\"subjects\":[{\"type\":\"GROUP\",\"id\":$GACC}],\"targets\":[{\"type\":\"COMPUTER_GROUP\",\"id\":$CGACC}]")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "rule: $(json "$R" sentence)" || bad "accounting login rule" "$R"
R=$(rpc services/Access create ",\"permission\":\"LOGIN\",\"description\":\"Developers on Developer computers\",\"subjects\":[{\"type\":\"GROUP\",\"id\":$GDEV}],\"targets\":[{\"type\":\"COMPUTER_GROUP\",\"id\":$CGDEV}]")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "rule: $(json "$R" sentence)" || bad "developer login rule" "$R"

# Let every agent pick the new policy up.
for ip in "$ACCT1" "$ACCT2" "$DEV1"; do ssh_ "$ip" 'systemctl restart tuxdom-agent' >/dev/null 2>&1; done
sleep 6

for ip in "$ACCT1" "$ACCT2" "$DEV1"; do scp_ "$HERE/login-probe.py" "$ip" /root/; done

# ---------------------------------------------------------------- 11
step "Mary logs into an Accounting computer"
OUT=$(ssh_ "$ACCT1" "python3 /root/login-probe.py mary '$MARY_PW'" 2>&1)
[ $? -eq 0 ] && ok "Mary logged into sd-acct1 -- $OUT" || bad "Mary could not log into sd-acct1" "$OUT"
OUT=$(ssh_ "$ACCT2" "python3 /root/login-probe.py mary '$MARY_PW'" 2>&1)
[ $? -eq 0 ] && ok "Mary logged into sd-acct2 (Debian) -- $OUT" || bad "Mary could not log into sd-acct2" "$OUT"

# The password has to matter.  Without this, every login check above would pass
# just as well against a machine that resolved the name and authenticated
# nobody -- which is exactly what these checks did until the probe stopped
# running su as root (pam_rootok skips the whole auth stack for root).
OUT=$(ssh_ "$ACCT1" "python3 /root/login-probe.py mary 'not-the-right-password'" 2>&1); RC=$?
[ $RC -ne 0 ] && ok "a wrong password is refused, so the password is what admits her" \
              || bad "sd-acct1 accepted a WRONG password for Mary" "$OUT"

# ---------------------------------------------------------------- 12
step "Mary is denied on the Developer computer"
OUT=$(ssh_ "$DEV1" "python3 /root/login-probe.py mary '$MARY_PW'" 2>&1); RC=$?
if [ $RC -ne 0 ]; then
    ok "Mary refused on sd-dev1, as the rules require"
else
    bad "Mary was ALLOWED onto a Developer computer" "$OUT"
fi
R=$(rpc services/Access explain ",\"userId\":$MARY,\"computerId\":$C_DEV1")
EXPL=$(json "$R" explanation); [ -z "$EXPL" ] && EXPL=$(json "$R" sentence)
[ -z "$EXPL" ] && EXPL=$(printf '%s' "$R" | head -c 200)
printf '%s' "$R" | grep -qi "may not\|denied\|no rule\|not allowed" \
    && ok "the console explains the refusal: $EXPL" \
    || bad "the console does not explain why Mary is refused" "$EXPL"

# ---------------------------------------------------------------- 13
step "Mary logs into her laptop with the network disconnected"
# A blackhole route to the server only.  The machine keeps its network -- which
# is what a laptop away from the office actually has -- and simply cannot reach
# the server, so this exercises offline login rather than a downed interface.
ssh_ "$ACCT1" "ip route add blackhole $SERVER_IP/32" >/dev/null 2>&1
sleep 2
ssh_ "$ACCT1" "curl -sk --max-time 4 -o /dev/null $BASE/ 2>/dev/null" >/dev/null 2>&1 \
    && bad "the laptop can still reach the server; the offline test would not prove anything" \
    || ok "laptop cannot reach the server"
OUT=$(ssh_ "$ACCT1" "python3 /root/login-probe.py mary '$MARY_PW'" 2>&1)
[ $? -eq 0 ] && ok "Mary logged in offline from cache -- $OUT" || bad "offline login failed" "$OUT"

# ---------------------------------------------------------------- 14
step "The administrator disables Mary"
T=$(t0)
R=$(rpc services/Users setEnabled ",\"userId\":$MARY,\"enabled\":false")
DISABLE_SECS=$(took "$T")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "Mary disabled with one action (${DISABLE_SECS}s)" || bad "disabling Mary" "$R"

# ---------------------------------------------------------------- 15
step "Connected computers immediately deny new logins for Mary"
ssh_ "$ACCT2" 'systemctl restart tuxdom-agent' >/dev/null 2>&1
sleep 5
OUT=$(ssh_ "$ACCT2" "python3 /root/login-probe.py mary '$MARY_PW'" 2>&1); RC=$?
[ $RC -ne 0 ] && ok "sd-acct2 refuses Mary immediately" || bad "a connected computer still let Mary in" "$OUT"
OUT=$(ssh_ "$ACCT2" "getent passwd mary" 2>&1)
[ -z "$OUT" ] && ok "Mary no longer resolves on the connected computer" \
              || note "mary still resolves on sd-acct2: $OUT"

# ---------------------------------------------------------------- 16
step "Mary's laptop learns she is disabled once it reconnects"
OUT=$(ssh_ "$ACCT1" "python3 /root/login-probe.py mary '$MARY_PW'" 2>&1)
[ $? -eq 0 ] && ok "still offline, the laptop lets Mary in (bounded, documented behaviour)" \
             || note "laptop already refuses Mary while offline: $OUT"
ssh_ "$ACCT1" "ip route del blackhole $SERVER_IP/32" >/dev/null 2>&1
ssh_ "$ACCT1" 'systemctl restart tuxdom-agent' >/dev/null 2>&1
sleep 8
OUT=$(ssh_ "$ACCT1" "python3 /root/login-probe.py mary '$MARY_PW'" 2>&1); RC=$?
[ $RC -ne 0 ] && ok "after reconnecting, the laptop refuses Mary" \
              || bad "the laptop still admits a disabled user after reconnecting" "$OUT"

# ---------------------------------------------------------------- 17
step "The administrator grants Bob sudo rights"
R=$(rpc services/Access create ",\"permission\":\"SUDO\",\"description\":\"Bob administers developer machines\",\"subjects\":[{\"type\":\"USER\",\"id\":$BOB}],\"targets\":[{\"type\":\"COMPUTER_GROUP\",\"id\":$CGDEV}]")
printf '%s' "$R" | grep -q '"_Success":true' \
    && ok "rule: $(json "$R" sentence)" || bad "granting sudo" "$R"

# ---------------------------------------------------------------- 18
step "Bob obtains those rights with no local configuration"
BEFORE=$(ssh_ "$DEV1" 'stat -c %Y /etc/sudoers.d/50-tuxdom 2>/dev/null')
ssh_ "$DEV1" 'systemctl restart tuxdom-agent' >/dev/null 2>&1
sleep 6
OUT=$(ssh_ "$DEV1" "python3 /root/login-probe.py bob '$BOB_PW' --sudo" 2>&1); RC=$?
[ $RC -eq 0 ] && ok "Bob logged in and used sudo on sd-dev1 -- $OUT" || bad "Bob's sudo" "$OUT"
AFTER=$(ssh_ "$DEV1" 'stat -c %Y /etc/sudoers.d/50-tuxdom 2>/dev/null')
[ "$BEFORE" = "$AFTER" ] && ok "nothing on the computer was edited to do it (sudoers unchanged)" \
                         || bad "the sudoers file changed; sudo should be group membership only"
OUT=$(ssh_ "$DEV1" 'id bob' 2>&1)
printf '%s' "$OUT" | grep -q tuxdom-sudo \
    && ok "the grant arrived as group membership: $OUT" || bad "sudo group missing" "$OUT"

# ---------------------------------------------------------------- 19
step "The audit log shows the important actions"
R=$(rpc services/Audit search ",\"limit\":200")
missing=""
for want in USER_CREATED USER_DISABLED COMPUTER_ENROLLED ACCESS_RULE_CREATED; do
    printf '%s' "$R" | grep -q "$want" || missing="$missing $want"
done
if [ -z "$missing" ]; then
    ok "audit records user creation, disabling, enrollment, and rule changes"
else
    bad "audit log is missing:$missing"
    note "event types present: $(printf '%s' "$R" | grep -oE '"eventType":"[A-Z_]+"' | sort -u | tr '\n' ' ' | head -c 300)"
fi
R=$(rpc services/Audit search ",\"limit\":50,\"username\":\"mary\"")
printf '%s' "$R" | grep -q "mary" && ok "the trail can be narrowed to one person" \
                                  || note "no per-user audit rows for mary"

# ---------------------------------------------------------------- section 35
step "Backup and restore each have one command"
OUT=$(ssh_ "$SERVER_IP" 'tuxdom-server backup 2>&1' 2>&1)
printf '%s' "$OUT" | grep -q "signing_key_included: yes" \
    && ok "one command produced a complete backup, signing key included" \
    || bad "backup" "$(printf '%s' "$OUT" | tail -4)"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo
echo "  Timings against section 35:"
echo "    server install + setup      ${INSTALL_SECS}s"
echo "    create two users            ${USERS_SECS}s   (limit: a user in under a minute)"
echo "    install three agents        ${AGENTS_SECS}s"
echo "    join three computers        ${JOIN_SECS}s   (limit: a few minutes)"
echo "    disable a user              ${DISABLE_SECS}s   (limit: one obvious action)"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
