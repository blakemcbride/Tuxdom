#!/usr/bin/env bash
#
# Phase 1 exit criterion: users and groups can be administered entirely through
# the browser.
#
# Every call here is one the console screens actually make, in the order a
# screen makes them, so a pass means the browser workflow is backed end to end.
# The screens themselves are checked separately (syntax + served); this proves
# the half that can silently break -- the services behind the buttons.
#
# Usage:  tests/api/console-test.sh [base-url]
#
set -u

BASE="${1:-http://localhost:8001}"
PASS=0
FAIL=0
ok()  { echo "  PASS  $1"; PASS=$((PASS+1)); }
bad() { echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; FAIL=$((FAIL+1)); }
sec() { echo; echo "== $1"; }

json() { printf '%s' "$1" | sed -n "s/.*\"$2\":\"\\([^\"]*\\)\".*/\\1/p"; }
jnum() { printf '%s' "$1" | sed -n "s/.*\"$2\":\\([0-9-]*\\).*/\\1/p"; }

SUFFIX="$$"
TESTUSER="phase1u${SUFFIX}"
TESTGRP="phase1g${SUFFIX}"

# ---------------------------------------------------------------------------
sec "Administrator signs in"

#  The local development server writes its first-admin password to a file in the
#  tree.  A server anywhere else does not, so TUX_ADMIN_PW wins when it is set --
#  which is what lets this suite run against a real installation rather than
#  only against the machine it was written on.
ADMIN_PW="${TUX_ADMIN_PW:-$(sed -n 's/^Password: //p' admin/src/main/backend/first-admin-password.txt 2>/dev/null)}"
LOGIN=$(curl -sk -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"admin\",\"password\":\"$ADMIN_PW\"}")
UUID=$(json "$LOGIN" uuid)
[ -n "$UUID" ] && ok "console login" || { bad "console login" "$LOGIN"; exit 1; }

rpc() { curl -sk -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"$1\",\"_method\":\"$2\",\"_uuid\":\"$UUID\"$3}"; }

succeeded() { case "$1" in *'"_Success":true'*) return 0 ;; *) return 1 ;; esac; }

# A non-administrator signs in -- and reaches only their own things.
#
# This used to assert the opposite: that a valid password from somebody who is
# not an administrator was refused outright.  That rule was removed
# deliberately.  It made the self-service portal unreachable by everybody it was
# built for, and it was standing in for authorization -- half the service
# methods carry no role check because "has a session" used to imply "is an
# administrator".  What replaced it is a default-deny on the request path
# (com.tuxdom.auth.ServiceAccess), so the interesting question is no
# longer "can they get in" but "what can they reach once they have".
#
# Both halves are asserted here, because a suite that checked only the first
# would pass just as well against a server with no authorization at all.
#  This suite's OWN probe, created here.
#
#  It used to sign in as "mary" with a password another suite sets.  That made
#  it pass or fail depending on which suite ran last -- and when it failed it
#  reported "a non-administrator could not sign in", which reads like a product
#  defect and is not one.  A test that depends on another test's user is
#  testing that other test.
NOADMIN_USER="zzconsole"
NOADMIN_PW='ZzConsole!9137xK'
for I in $(rpc services/Users list ",\"search\":\"$NOADMIN_USER\"" | python3 -c "
import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
for u in d.get('users',[]):
    if u.get('username')=='$NOADMIN_USER': print(u['userId'])"); do
    rpc services/Users delete ",\"userId\":$I" >/dev/null 2>&1
done
NOADMIN_ID=$(rpc services/Users create ",\"username\":\"$NOADMIN_USER\",\"displayName\":\"Zz Console\",\"password\":\"$NOADMIN_PW\"" \
             | sed -n 's/.*"userId":\([0-9]*\).*/\1/p')
trap 'rpc services/Users delete ",\"userId\":$NOADMIN_ID" >/dev/null 2>&1' EXIT

NOADMIN=$(curl -sk -X POST "$BASE/rest" -H 'Content-Type: application/json' \
          -d "{\"_class\":\"\",\"_method\":\"Login\",\"username\":\"$NOADMIN_USER\",\"password\":\"$NOADMIN_PW\"}")
NOADMIN_UUID=$(json "$NOADMIN" uuid)
case "$NOADMIN" in
    *'"uuid"'*) ok "a non-administrator can sign in to reach their own portal" ;;
    *) bad "a non-administrator could not sign in" "$NOADMIN" ;;
esac
case "$NOADMIN" in
    *'"isAdmin":false'*) ok "and the response says they are not an administrator" ;;
    *) bad "the sign-in response does not distinguish them from an administrator" "$NOADMIN" ;;
esac
if [ -n "$NOADMIN_UUID" ]; then
    R=$(curl -sk -X POST "$BASE/rest" -H 'Content-Type: application/json' \
        -d "{\"_class\":\"services/Users\",\"_method\":\"list\",\"_uuid\":\"$NOADMIN_UUID\"}")
    case "$R" in
        *'"_Success":true'*) bad "a non-administrator read the user directory" "$R" ;;
        *) ok "and cannot read the user directory" ;;
    esac
fi

# ---------------------------------------------------------------------------
sec "Dashboard"

R=$(rpc services/Dashboard summary "")
succeeded "$R" && ok "dashboard summary loads" || bad "dashboard summary" "$R"
case "$R" in
    *'"organization"'*) ok "organization name present" ;;
    *) bad "organization missing" "$R" ;;
esac
case "$R" in
    *'"attention"'*) ok "attention list present" ;;
    *) bad "attention list missing" ;;
esac
# Assert that migrations have run, not a specific number.  Pinning the literal
# means every new migration breaks this test for no reason, and a test that
# fails for no reason is a test people learn to ignore.
SCHEMA_V=$(printf '%s' "$R" | sed -n 's/.*"schemaVersion":\([0-9]*\).*/\1/p')
if [ -n "$SCHEMA_V" ] && [ "$SCHEMA_V" -ge 2 ]; then
    ok "schema migrations have been applied (version $SCHEMA_V)"
else
    bad "schema version" "$(printf '%s' "$R" | head -c 200)"
fi

# ---------------------------------------------------------------------------
sec "Users screen"

R=$(rpc services/Users list ",\"search\":\"\"")
succeeded "$R" && ok "user list loads" || bad "user list" "$R"

R=$(rpc services/Users create ",\"username\":\"$TESTUSER\",\"displayName\":\"Phase One\",\"email\":\"p1@example.com\",\"password\":\"phase1-password\",\"isAdmin\":false")
UID_=$(jnum "$R" userId)
[ -n "$UID_" ] && ok "create user" || bad "create user" "$R"

R=$(rpc services/Users list ",\"search\":\"phase1u\"")
case "$R" in
    *"$TESTUSER"*) ok "search finds the new user" ;;
    *) bad "search" "$R" ;;
esac

R=$(rpc services/Users get ",\"userId\":$UID_")
succeeded "$R" && ok "user detail loads" || bad "user detail" "$R"
for field in allGroups activity hasPassword notes; do
    case "$R" in
        *"\"$field\""*) ok "detail includes $field" ;;
        *) bad "detail missing $field" ;;
    esac
done

R=$(rpc services/Users update ",\"userId\":$UID_,\"displayName\":\"Phase One Edited\",\"email\":\"edited@example.com\",\"notes\":\"created by the Phase 1 test\"")
succeeded "$R" && ok "edit user" || bad "edit user" "$R"

R=$(rpc services/Users get ",\"userId\":$UID_")
case "$R" in
    *"Phase One Edited"*) ok "edit persisted" ;;
    *) bad "edit did not persist" "$R" ;;
esac
case "$R" in
    *"created by the Phase 1 test"*) ok "notes field persisted (schema v2 column)" ;;
    *) bad "notes not persisted" ;;
esac

R=$(rpc services/Users setPassword ",\"userId\":$UID_,\"password\":\"another-password\"")
succeeded "$R" && ok "set password" || bad "set password" "$R"

R=$(rpc services/Users setEnabled ",\"userId\":$UID_,\"enabled\":false")
succeeded "$R" && ok "disable user" || bad "disable user" "$R"
R=$(rpc services/Users setEnabled ",\"userId\":$UID_,\"enabled\":true")
succeeded "$R" && ok "enable user" || bad "enable user" "$R"

# ---------------------------------------------------------------------------
sec "Groups screen"

R=$(rpc services/Groups list ",\"search\":\"\"")
succeeded "$R" && ok "group list loads" || bad "group list" "$R"

R=$(rpc services/Groups create ",\"name\":\"$TESTGRP\",\"description\":\"Phase 1 test group\"")
GID=$(jnum "$R" groupId)
[ -n "$GID" ] && ok "create group" || bad "create group" "$R"

R=$(rpc services/Groups get ",\"groupId\":$GID")
succeeded "$R" && ok "group detail loads" || bad "group detail" "$R"
case "$R" in
    *'"available"'*) ok "detail includes non-members, so membership is one editor" ;;
    *) bad "available list missing" ;;
esac

R=$(rpc services/Groups setMembership ",\"userId\":$UID_,\"groupId\":$GID,\"member\":true")
succeeded "$R" && ok "add member" || bad "add member" "$R"

R=$(rpc services/Groups get ",\"groupId\":$GID")
case "$R" in
    *"$TESTUSER"*) ok "member appears in the group" ;;
    *) bad "member not in group" "$R" ;;
esac

R=$(rpc services/Users get ",\"userId\":$UID_")
case "$R" in
    *"$TESTGRP"*) ok "group appears on the user -- both sides agree" ;;
    *) bad "group not on user" "$R" ;;
esac

R=$(rpc services/Groups update ",\"groupId\":$GID,\"description\":\"edited\",\"enabled\":true")
succeeded "$R" && ok "edit group" || bad "edit group" "$R"

# A group with members must not be deletable without warning the administrator.
R=$(rpc services/Groups delete ",\"groupId\":$GID")
case "$R" in
    *"still has 1 member"*) ok "refuses to delete a group that still has members" ;;
    *) bad "deleted a non-empty group" "$R" ;;
esac

R=$(rpc services/Groups setMembership ",\"userId\":$UID_,\"groupId\":$GID,\"member\":false")
succeeded "$R" && ok "remove member" || bad "remove member" "$R"

R=$(rpc services/Groups delete ",\"groupId\":$GID")
succeeded "$R" && ok "delete empty group" || bad "delete group" "$R"

# ---------------------------------------------------------------------------
sec "Guard rails"

R=$(rpc services/Users create ",\"username\":\"Bad Name\",\"displayName\":\"x\",\"password\":\"whatever1\"")
case "$R" in
    *"not a valid login name"*) ok "invalid login name refused with a readable reason" ;;
    *) bad "invalid name accepted" "$R" ;;
esac

R=$(rpc services/Groups create ",\"name\":\"tuxdom-sudo\",\"description\":\"x\"")
case "$R" in
    *"reserved by the system"*) ok "the synthetic sudo group name is reserved" ;;
    *) bad "reserved group name accepted" "$R" ;;
esac

ADMIN_ID=$(rpc services/Users list ",\"search\":\"admin\"" | sed -n 's/.*"username":"admin"[^}]*"userId":\([0-9]*\).*/\1/p')
[ -z "$ADMIN_ID" ] && ADMIN_ID=$(rpc services/Users list ",\"search\":\"admin\"" | sed -n 's/.*"userId":\([0-9]*\)[^}]*"username":"admin".*/\1/p')
if [ -n "$ADMIN_ID" ]; then
    R=$(rpc services/Users update ",\"userId\":$ADMIN_ID,\"isAdmin\":false")
    case "$R" in
        *"only administrator"*) ok "refuses to remove the last administrator" ;;
        *) bad "allowed removing the last administrator" "$R" ;;
    esac
    R=$(rpc services/Users delete ",\"userId\":$ADMIN_ID")
    case "$R" in
        *"only administrator"*|*"your own account"*) ok "refuses to delete the last administrator" ;;
        *) bad "allowed deleting the last administrator" "$R" ;;
    esac
else
    bad "could not locate the admin account"
fi

# ---------------------------------------------------------------------------
sec "Audit screen"

R=$(rpc services/Audit eventTypes "")
succeeded "$R" && ok "event type list loads" || bad "event types" "$R"

R=$(rpc services/Audit search ",\"hours\":24,\"max\":100")
succeeded "$R" && ok "audit search loads" || bad "audit search" "$R"

# Everything this test just did must be visible in the trail.
R=$(rpc services/Audit search ",\"search\":\"$TESTUSER\",\"hours\":0,\"max\":100")
for ev in USER_CREATED USER_MODIFIED CREDENTIAL_RESET USER_DISABLED USER_ENABLED; do
    case "$R" in
        *"$ev"*) ok "audit recorded $ev" ;;
        *) bad "audit missing $ev" ;;
    esac
done

R=$(rpc services/Audit search ",\"eventType\":\"GROUP_CREATED\",\"hours\":0,\"max\":50")
case "$R" in
    *"$TESTGRP"*) ok "audit filter by event type works" ;;
    *) bad "event type filter" "$(printf '%s' "$R" | head -c 200)" ;;
esac

# ---------------------------------------------------------------------------
sec "Clean up"

R=$(rpc services/Users delete ",\"userId\":$UID_")
succeeded "$R" && ok "delete user" || bad "delete user" "$R"

R=$(rpc services/Users list ",\"search\":\"$TESTUSER\"")
case "$R" in
    *"$TESTUSER"*) bad "user still present after delete" ;;
    *) ok "user is gone" ;;
esac

echo
echo "======================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================"
[ "$FAIL" -eq 0 ]
