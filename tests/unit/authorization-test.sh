#!/usr/bin/env bash
#
# Every console method that CHANGES something must check the caller's role.
#
# This is a source-level check, not an API one, and it exists because of what a
# Version 2 security review found: fifteen mutating service methods performed no
# authorization check at all.  Console access already required an administrator,
# so it was not reachable by an ordinary user -- but roles (plan sections 29-30)
# exist precisely to limit an administrator's reach, and an Auditor whose only
# capability is VIEW could create groups, disable computers, and delete access
# rules.
#
# It was not found by reading the code.  It was found by asking, mechanically,
# which methods mention AdminRoles -- which is why that question is now asked on
# every run.  The next person to add a service method will forget in exactly the
# same way.
#
# Usage:  tests/unit/authorization-test.sh
#
set -uo pipefail

cd "$(dirname "$0")/../.."
SERVICES="admin/src/main/backend/services"

PASS=0; FAIL=0
ok()  { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad() { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }

echo "======================================================================"
echo "  Every state-changing service method checks a role"
echo "======================================================================"
echo

#  Methods whose names say they only read, plus the deliberate exceptions.
#  Each exception is listed by name so that adding one is a visible act.
UNPROTECTED=$(python3 - "$SERVICES" <<'PY'
import os, re, sys

services = sys.argv[1]

#  Read-only by name.  A method called "list" that writes is a naming problem,
#  and would be caught by review rather than by this.
READ_PREFIXES = ('list', 'get', 'search', 'find', 'status', 'history', 'summary',
                 'explain', 'effective', 'catalog', 'scopes', 'simulate', 'check',
                 'eventTypes', 'launcher', 'detail', 'softwareCatalog', 'forComputer',
                 'forUser', 'me', 'sessions', 'loginHistory')

#  Deliberate exceptions, each with its reason.
ALLOWED = {
    ('Login.groovy',   'login'):        'authentication itself; there is no caller yet',
    ('Mfa.groovy',     'beginLogin'):   'authentication itself',
    ('Mfa.groovy',     'completeLogin'):'authentication itself',
    ('Mfa.groovy',     'enroll'):       'acts on the caller\'s own account',
    ('Mfa.groovy',     'confirm'):      'acts on the caller\'s own account',
    ('Mfa.groovy',     'disable'):      'acts on the caller\'s own account',
    ('Mfa.groovy',     'regenerateRecoveryCodes'): 'acts on the caller\'s own account',
    ('Profile.groovy', 'changePassword'):'acts on the caller\'s own account',
    ('Profile.groovy', 'update'):       'acts on the caller\'s own account',
    ('Profile.groovy', 'endSession'):   'acts on the caller\'s own session',
    ('Profile.groovy', 'endOtherSessions'): 'acts on the caller\'s own sessions',
    ('SshKeys.groovy', 'add'):          'acts on the caller\'s own account',
    ('SshKeys.groovy', 'remove'):       'acts on the caller\'s own account',
    ('FileUpload.groovy', 'upload'):    'framework example, not a domain operation',
    ('Mfa.groovy',     'begin'):        'authentication itself',
    ('Profile.groovy', 'revokeSession'):'refuses any session that is not the caller\'s own',
    ('Roles.groovy',   'mine'):         'reports the caller\'s own roles',
    ('SshKeys.groovy', 'mine'):         'reports the caller\'s own keys',
    ('Inventory.groovy','dashboard'):   'read-only',
}

out = []
for name in sorted(os.listdir(services)):
    if not name.endswith('.groovy'):
        continue
    src = open(os.path.join(services, name)).read()
    for m in re.finditer(
            r'\n    (?:public )?void (\w+)\(JSONObject injson, JSONObject outjson, '
            r'Connection db, ProcessServlet servlet\) \{(.*?)\n    \}', src, re.S):
        meth, body = m.group(1), m.group(2)
        if meth.startswith(READ_PREFIXES):
            continue
        if (name, meth) in ALLOWED:
            continue
        if 'AdminRoles.require' in body or 'requireCanChange' in body:
            continue
        #  Acting only on the caller's own identity is its own authorization.
        if 'getUserData().getUserId()' in body and 'userId' not in body.split('\n')[0]:
            pass
        out.append('%s %s' % (name, meth))

print('\n'.join(out))
PY
)

if [ -z "$UNPROTECTED" ]; then
    ok "every state-changing service method checks a role"
else
    bad "these change state without checking the caller's role:"
    printf '%s\n' "$UNPROTECTED" | sed 's/^/          /'
fi

#  And the roles themselves must still be distinguishable: if every role got
#  every capability the checks above would pass and mean nothing.
DISTINCT=$(grep -c 'return new HashSet<>(Arrays.asList' \
           admin/src/main/precompiled/com/tuxdom/auth/AdminRoles.java 2>/dev/null || echo 0)
[ "$DISTINCT" -ge 2 ] \
    && ok "and the roles have genuinely different capabilities" \
    || bad "every role appears to grant the same thing"

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
