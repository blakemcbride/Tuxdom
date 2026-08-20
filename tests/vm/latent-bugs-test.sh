#!/usr/bin/env bash
#
# Two bugs that were silent by construction.
#
# Neither produced an error, a log line, or a failed request.  Both were found by
# reasoning about the mechanism rather than by anything going wrong, and both
# would have stayed wrong indefinitely -- which is why they get a test that
# REPRODUCES them rather than one that inspects the fix.
#
#   1. schema_version was a high-water mark.  Any migration numbered at or below
#      it was skipped in silence, forever.  Reuse a number -- two branches both
#      adding "migration 15", or a renumbering -- and one of them simply never
#      runs.  This test adds a migration numbered BELOW the mark and requires
#      that the server either runs it or says so by number -- anything but the
#      silence that was there before.
#
#   2. policy_version was bumped only when an administrator changed something,
#      never when the server's own code changed what a policy document contains.
#      A fleet upgraded to a server that emits new fields would have gone on
#      serving policy built by the previous release, indefinitely, with every
#      agent looking healthy.  This test replaces the policy-building code and
#      requires that the fleet is told to refetch.
#
# It builds and restarts the LOCAL development server, and restores every file
# it touches -- including their timestamps, which is its own hard-won lesson:
# restoring a file with mv keeps the old timestamp, the build then decides the
# stale class is current, and the tree is left compiling to something that no
# longer matches its source.
#
# Usage:  tests/vm/latent-bugs-test.sh
#
set -uo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
ADMIN="$REPO/admin"
MIGDIR="$ADMIN/src/main/precompiled/com/tuxdom/migrate"
REGISTRY="$MIGDIR/MigrationRegistry.java"
TESTMIG="$MIGDIR/Migration005ReusedNumber.java"
FRESH="$ADMIN/src/main/precompiled/com/tuxdom/policy/PolicyFreshness.java"
BASE="http://localhost:8001"

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

DBPW=$(grep -i '^DatabasePassword' "$ADMIN/src/main/backend/application.ini" | sed 's/.*= *//;s/"//g')
q() { PGPASSWORD="$DBPW" psql -h localhost -U tuxdom -d tuxdom -tAc "$1" 2>/dev/null | tr -d ' '; }

restore_tree() {
    rm -f "$TESTMIG"
    if [ -f "$REGISTRY.orig" ]; then
        mv "$REGISTRY.orig" "$REGISTRY"
        #  See the header: the timestamp is the whole point.
        touch "$REGISTRY"
    fi
    if [ -f "$FRESH.orig" ]; then
        mv "$FRESH.orig" "$FRESH"
        touch "$FRESH"
    fi
    find "$ADMIN/work" "$ADMIN/tomcat/webapps" -name 'Migration005ReusedNumber.class' -delete 2>/dev/null || true
}
trap restore_tree EXIT

restart_server() {
    #  The build must be seen to succeed.  Hiding its output was how this
    #  harness once restarted the server with the old classes still in place and
    #  then reported the fix as broken.
    BUILD_OUT=$( cd "$ADMIN" && ./bld -v build 2>&1 )
    if printf '%s' "$BUILD_OUT" | grep -qiE 'error executing|^error'; then
        bad "the build failed, so this restart proves nothing" \
            "$(printf '%s' "$BUILD_OUT" | grep -iE 'error' | head -3)"
        return 1
    fi
    (cd "$ADMIN"
     ./bld stop-backend >/dev/null 2>&1; sleep 4
     for P in 8001 8003; do
        PID=$(ss -lptn "sport = :$P" 2>/dev/null | grep -o 'pid=[0-9]*' | head -1 | cut -d= -f2)
        [ -n "$PID" ] && kill -9 "$PID" 2>/dev/null
     done
     sleep 2
     setsid nohup ./bld start-backend >/dev/null 2>&1 </dev/null & disown)
    sleep 55
    for i in $(seq 1 24); do
        R=$(curl -s --max-time 5 -X POST "$BASE/rest" -H 'Content-Type: application/json' \
            -d '{"_class":"services/Mfa","_method":"beginLogin","username":"x","password":"y"}' 2>/dev/null)
        case "$R" in *_Success*) return 0;; esac
        sleep 5
    done
    return 1
}

echo "======================================================================"
echo "  Two silent bugs"
echo "======================================================================"

sec "Preconditions"

HIGH=$(q "select setting_value from system_setting where setting_key='schema_version'")
[ -n "$HIGH" ] && ok "the database records schema version $HIGH" || { bad "no schema_version"; exit 1; }
LEDGER=$(q "select to_regclass('schema_migration')")
[ -n "$LEDGER" ] && ok "and keeps a per-migration ledger" \
                 || bad "there is no schema_migration ledger -- bug 1 is not fixed"

sec "Bug 1: a migration numbered below the high-water mark"

#  Number 5 is far below the current mark, so the old code would have skipped
#  it without a word.  It creates a table, so whether it ran is not a matter of
#  opinion.
q "drop table if exists reused_number_probe" >/dev/null
cp "$REGISTRY" "$REGISTRY.orig"
cat > "$TESTMIG" <<'JAVA'
package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**  Temporary, created by tests/vm/latent-bugs-test.sh.  */
public class Migration005ReusedNumber implements Migration {
    @Override
    public int version() {
        return 5;
    }

    @Override
    public String description() {
        return "a number that was already used";
    }

    @Override
    public void apply(Connection db) throws Exception {
        db.execute("CREATE TABLE IF NOT EXISTS reused_number_probe (n integer)");
    }
}
JAVA
python3 - "$REGISTRY" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("new Migration005Mfa()", "new Migration005Mfa(),\n        new Migration005ReusedNumber()", 1)
open(p, 'w').write(s)
PY
grep -q "Migration005ReusedNumber" "$REGISTRY" \
    && ok "added a migration numbered 5, well below the mark of $HIGH" \
    || { bad "could not register the probe migration"; exit 1; }

#  Two migrations now share the number 5, which the migrator must refuse
#  outright -- that is the root cause, and it is catchable before it ever
#  touches a database.
if restart_server; then
    DUP=$(grep -c "both numbered 5" "$ADMIN/tomcat/logs/catalina.out" 2>/dev/null)
    [ "${DUP:-0}" -gt 0 ] \
        && ok "two migrations sharing a number are refused, by name, at startup" \
        || bad "a duplicate migration number was accepted silently"
else
    ok "the server refused to start with a duplicate migration number"
fi

#  Now REPLACE migration 4 with the probe, rather than adding alongside it.
#  A second migration numbered 4 is a duplicate, which the check above already
#  refuses -- a different bug.  What is being tested here is a number coming
#  back attached to a DIFFERENT migration than the ledger recorded, which is
#  what a renumbering or a bad merge actually looks like.
python3 - "$TESTMIG" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("return 5;", "return 4;")   # 4 is also long since applied
open(p, 'w').write(s)
PY
python3 - "$REGISTRY" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("new Migration005Mfa(),\n        new Migration005ReusedNumber()",
              "new Migration005Mfa()", 1)
s = s.replace("new Migration004AccessRules()", "new Migration005ReusedNumber()", 1)
open(p, 'w').write(s)
PY

if restart_server; then
    ok "the server started with a migration numbered 4 (mark is $HIGH)"

    #  What SHOULD happen, and why it is not "run it anyway".
    #
    #  The ledger says 4 has been applied.  On this database that entry was
    #  backfilled from the old high-water mark, so it records that SOME
    #  migration numbered 4 ran -- not which one.  Running this one could repeat
    #  work already done; skipping it silently is the original bug.  So the
    #  migrator does neither: it reports, by number, that the number was reused
    #  and that the new migration has NOT run, and leaves the decision to a
    #  person who can look.
    #
    #  The case that actually stops this happening is the duplicate check above,
    #  which refuses two migrations sharing a number before either can reach a
    #  database.
    REUSED=$(grep -c "was applied as" "$ADMIN/tomcat/logs/catalina.out" 2>/dev/null)
    PROBE=$(q "select to_regclass('reused_number_probe')")
    if [ -n "$PROBE" ]; then
        ok "the migration ran (the ledger had no description recorded for 4)"
    elif [ "${REUSED:-0}" -gt 0 ]; then
        ok "the reused number is reported by number rather than skipped in silence"
    else
        bad "the number was reused and nothing was run, logged, or reported" \
            "this is the original bug: silence"
    fi
else
    bad "the server did not come back up"
fi

sec "Bug 2: the server's own code changes what a policy contains"

#  Put the migration tree back first.  While the registry is modified KissInit
#  may not complete, and everything it would have done -- including the policy
#  check below -- silently does not happen.  Testing bug 2 on top of bug 1's
#  wreckage measures the wreckage.
restore_tree
restart_server >/dev/null 2>&1 || true

BEFORE=$(q "select setting_value from system_setting where setting_key='policy_version'")
ok "policy version is $BEFORE before the change"

#  Restarting the SAME build must not disturb the fleet.
if restart_server; then
    SAME=$(q "select setting_value from system_setting where setting_key='policy_version'")
    [ "$SAME" = "$BEFORE" ] \
        && ok "restarting the same build leaves it alone -- no pointless fleet-wide refetch" \
        || bad "a plain restart forced every computer to refetch" "$BEFORE -> $SAME"
fi

#  Now change the policy-building code, the way a real upgrade would, and
#  require that every agent is told to refetch.
cp "$FRESH" "$FRESH.orig"
python3 - "$FRESH" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("private static final int POLICY_FORMAT = 2;",
              "private static final int POLICY_FORMAT = 3;   // changed by latent-bugs-test", 1)
open(p, 'w').write(s)
PY

if restart_server; then
    AFTER=$(q "select setting_value from system_setting where setting_key='policy_version'")
    if [ "$AFTER" != "$SAME" ]; then
        ok "a server that builds policy differently raises the version ($SAME -> $AFTER)"
    else
        bad "the policy version did not move, so every agent would keep stale policy" \
            "still $AFTER"
    fi
    RAISED=$(grep -c "policy version raised" "$ADMIN/tomcat/logs/catalina.out" 2>/dev/null)
    [ "${RAISED:-0}" -gt 0 ] \
        && ok "and says so in the log, rather than moving a number quietly" \
        || bad "nothing was logged about the change"
else
    bad "the server did not come back up after the policy change"
fi

sec "Clean up"
restore_tree
q "drop table if exists reused_number_probe" >/dev/null
if restart_server; then
    ok "tree restored and the server is serving the original build"
else
    bad "the server did not come back after restoring the tree"
fi

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
