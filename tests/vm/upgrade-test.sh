#!/usr/bin/env bash
#
# Integration test: upgrading the server.
#
# Product plan section 33 lists "upgrade" among the integration tests, and
# section 21 specifies what an upgrade must do. This exercises the whole
# sequence against a real package, with a real schema migration, on a machine
# with a real computer joined to it.
#
# The claims under test:
#
#   - a backup is taken before anything is changed;
#   - the schema migration is applied and reported;
#   - the server is healthy afterwards, and says so;
#   - managed computers keep working *throughout* -- their cached policy
#     carries them across the restart, so nobody is locked out by an upgrade;
#   - a computer checks in and a central user logs in afterwards;
#   - an upgrade killed partway leaves a server running one version or the
#     other, never one that runs nothing.
#
# It builds its own 0.1.1 by injecting a migration into the working tree,
# building, and putting the tree back. That is intrusive, so the restore is in a
# trap: an interrupted run leaves the repository as it found it.
#
# Usage:  tests/vm/upgrade-test.sh [server-ip] [client-ip]
#
set -uo pipefail

SERVER="${1:-192.168.122.70}"
CLIENT="${2:-192.168.122.71}"
KEY="${TUX_DEMO_KEY:-/tmp/sd-phase7/demo_key}"
USER_NAME="${TUX_USER:-mary}"
USER_PW="${TUX_PASSWORD:-mary-demo-password-1}"

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
MIGDIR="$REPO/admin/src/main/precompiled/com/tuxdom/migrate"
REGISTRY="$MIGDIR/MigrationRegistry.java"
TESTMIG="$MIGDIR/Migration900UpgradeTest.java"
SPEC="$REPO/packaging/server-rpm/tuxdom-server.spec"
BUILDSH="$REPO/packaging/server-rpm/build-server-rpm.sh"
OUT011="${TUX_011_OUT:-/tmp/sd-upgrade-test}"

#  The real schema version this product is at, read from the registry rather than
#  written down here -- the day a migration is added, a hardcoded number would make
#  this test fail and look like a product problem.  The injected test migration sits
#  at 900, far above anything real, so the two can never collide.
BASE_SCHEMA=$(grep -oE 'new Migration[0-9]+' "$REGISTRY" | grep -oE '[0-9]+' | sed 's/^0*//' | sort -n | tail -1)
TEST_SCHEMA=900

PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  PASS  $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL  $1"; [ -n "${2:-}" ] && echo "        $2"; }
sec()  { echo; echo "== $1"; }

s_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$SERVER" "$@"; }
c_() { ssh -n -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
           -o LogLevel=ERROR -o ConnectTimeout=10 "root@$CLIENT" "$@"; }
put_() { scp -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
             -o LogLevel=ERROR "$1" "root@$2:$3" >/dev/null 2>&1; }

#  SQL goes over stdin and into a file on the server, then psql -f.  Every
#  earlier attempt at this passed SQL through nested ssh quoting, and the
#  dollar-quoting needed for string literals did not survive -- the queries came
#  back empty and the assertions blamed the product.
psql_() {   # psql_ <<'SQL' ... SQL
    ssh -i "$KEY" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null \
        -o LogLevel=ERROR -o ConnectTimeout=10 "root@$SERVER" \
        'cat > /tmp/sd-q.sql; PGPASSWORD=$(sed -n "s/^DatabasePassword *= *//p" /etc/tuxdom/server.ini | tr -d \") psql -h localhost -U tuxdom -d tuxdom -tAf /tmp/sd-q.sql' 2>/dev/null
}

restore_tree() {
    rm -f "$TESTMIG"
    if [ -f "$REGISTRY.orig" ]; then
        mv "$REGISTRY.orig" "$REGISTRY"
        #  mv preserves the saved file's timestamp, so the restored source looks
        #  OLDER than the class compiled from the modified version -- and the
        #  build, which decides by timestamp, leaves that class in place.  The
        #  result is a compiled registry that still instantiates
        #  Migration900UpgradeTest after its source has been deleted, so every
        #  later local start fails with NoClassDefFoundError inside KissInit,
        #  and the schema migration silently never runs.
        #
        #  That is not hypothetical: it cost an hour of hunting a "reference"
        #  that no file on disk contained.  Touching the source is what makes
        #  the next build actually rebuild it.
        touch "$REGISTRY"
    fi
    #  And remove the compiled remains of the temporary migration itself, so
    #  nothing can load a class whose source is gone.
    find "$REPO/admin/work" "$REPO/admin/tomcat/webapps" \
         -name 'Migration900UpgradeTest.class' -delete 2>/dev/null || true
    [ -f "$SPEC.orig" ]     && mv "$SPEC.orig" "$SPEC"
    [ -f "$BUILDSH.orig" ]  && mv "$BUILDSH.orig" "$BUILDSH"
    [ -f "$SPEC" ]    && touch "$SPEC"
    [ -f "$BUILDSH" ] && touch "$BUILDSH"

}

#  Put the SERVER's database back, separately from the source tree.
#
#  This test drives the schema up to 900 on purpose.  Left there, the server
#  reports a version beyond anything its code knows and every later start
#  refuses to migrate at all -- correctly, since a database from the future must
#  not be touched.  The suite passed and left the server unable to apply another
#  migration for the rest of its life, which is a worse outcome than the failure
#  it was testing for.
#
#  It is its OWN trap because restore_tree runs early and then clears the trap:
#  anything folded into it would never run at the end, which is exactly what
#  happened the first time.
restore_server_db() {
    #  Without a recorded baseline there is nothing to restore TO, but silence
    #  here is how damage escapes: say so, so a run that skipped the baseline is
    #  visible rather than assumed clean.
    if [ -z "${BASE_SCHEMA:-}" ]; then
        echo "  NOTE  no baseline schema version was recorded; the server database was not restored"
        return 0
    fi
    psql_ >/dev/null 2>&1 <<SQL || true
ALTER TABLE sd_user DROP COLUMN IF EXISTS upgrade_test_marker;
UPDATE system_setting SET setting_value = '$BASE_SCHEMA'
 WHERE setting_key = 'schema_version'
   AND setting_value ~ '^[0-9]+\$'
   AND setting_value::int > $BASE_SCHEMA;
DELETE FROM schema_migration WHERE version > $BASE_SCHEMA;
SQL
}
#  ONE exit trap, calling both restores.
#
#  There were two `trap ... EXIT` lines, and bash does not stack them: the
#  second silently replaced the first, so from the moment the database trap was
#  installed the tree was never restored.  Worse, whichever ran, the database
#  damage survived a real run -- the server was left recording schema version
#  900 with a fake migration in its ledger, which made every later server refuse
#  to start its migrations at all ("this database was written by a newer
#  release").  That is how a test suite breaks the product it is testing, weeks
#  after anybody ran it.
restore_all() {
    restore_tree
    restore_server_db
    #  release_lock is defined further down.  That is fine: this body runs at
    #  exit, by which time it exists.  Guarded anyway so a failure before that
    #  point cannot turn cleanup into its own error.
    if declare -F release_lock >/dev/null 2>&1; then
        release_lock
    fi
    true
}
trap restore_all EXIT

echo "======================================================================"
echo "  Upgrading the server  (server $SERVER, computer $CLIENT)"
echo "======================================================================"

# ---------------------------------------------------------------- build 0.1.1
sec "Building a 0.1.1 with a schema migration"

cp "$REGISTRY" "$REGISTRY.orig"
cp "$SPEC" "$SPEC.orig"
cp "$BUILDSH" "$BUILDSH.orig"

cat > "$TESTMIG" <<'JAVA'
package com.tuxdom.migrate;

import org.kissweb.database.Connection;

/**
 * A migration that exists only so tests/vm/upgrade-test.sh has something
 * observable to check. It is injected into the working tree by that script and
 * removed again afterwards; it is not part of the product.
 */
public class Migration900UpgradeTest implements Migration {

    @Override
    public int version() {
        //  Deliberately far above any real migration.  This class is injected into
        //  the working tree by this test, and a number the product might actually
        //  want next would collide with it the day someone adds one.
        return 900;
    }

    @Override
    public String description() {
        return "upgrade test marker";
    }

    @Override
    public void apply(Connection db) throws Exception {
        db.execute("ALTER TABLE sd_user ADD COLUMN IF NOT EXISTS upgrade_test_marker varchar(16)");
        db.execute("UPDATE sd_user SET upgrade_test_marker = 'applied'");
    }
}
JAVA

python3 - "$REGISTRY" <<'PY'
import sys
p = sys.argv[1]
t = open(p).read()
t = t.replace("        new Migration004AccessRules()",
              "        new Migration004AccessRules(),\n        new Migration900UpgradeTest()")
open(p, "w").write(t)
PY

sed -i 's/^%global tux_version 0.1.0/%global tux_version 0.1.1/' "$SPEC"
sed -i 's/^VERSION="0.1.0"/VERSION="0.1.1"/' "$BUILDSH"

rm -rf "$OUT011"
if "$BUILDSH" "$OUT011" >/tmp/upgrade-build.log 2>&1; then
    ok "built 0.1.1 with migration 900"
else
    bad "could not build 0.1.1" "$(tail -5 /tmp/upgrade-build.log)"
    echo; echo "PASS=$PASS FAIL=$FAIL"; exit 1
fi
restore_tree
#  Deliberately NOT another trap: restore_all above already calls this one.
#  Installing a second EXIT trap here is what discarded the first.

RPM011="$(ls -1 "$OUT011"/tuxdom-server-0.1.1-*.noarch.rpm 2>/dev/null | head -1)"
[ -n "$RPM011" ] || { bad "no 0.1.1 package was produced"; echo; echo "PASS=$PASS FAIL=$FAIL"; exit 1; }

# ---------------------------------------------------------------- repeatable
#
# This test only worked once.
#
# Migration 900 is applied to the server's real database and stays applied, so a
# second run upgrades a server that is already at schema 5, nothing migrates,
# and "the migration was not reported" fails -- pointing at the product when the
# only thing wrong is that the test does not clean up after itself.  A test that
# passes exactly once is worse than no test, because the second run's failure
# gets investigated as a regression.  It cost an investigation here.
#
# So the migration's effects are undone first, putting the database back the way
# a server that has never seen migration 900 would have it.
sec "Making this run repeatable"

#  The previous run also left 0.1.1 installed, so the upgrade under test would be
#  0.1.1 -> 0.1.1: no version change, no migration, three more failures that look
#  like the product.  Put the server back on 0.1.0 before touching the schema --
#  in that order, because 0.1.1 would simply re-apply migration 900 at its next
#  start and undo the reset.
CUR=$(s_ 'rpm -q --qf "%{VERSION}" tuxdom-server' 2>/dev/null)
if [ "$CUR" != "0.1.0" ]; then
    RPM010="$(ls -1t "$REPO"/packaging/server-rpm/out/tuxdom-server-0.1.0-*.noarch.rpm 2>/dev/null | head -1)"
    if [ -z "$RPM010" ]; then
        bad "installed version is $CUR and no 0.1.0 package exists to go back to" \
            "build one with packaging/server-rpm/build-server-rpm.sh"
    else
        put_ "$RPM010" "$SERVER" /root/ >/dev/null 2>&1
        s_ "rpm -Uvh --force /root/$(basename "$RPM010")" >/dev/null 2>&1
        sleep 25
        [ "$(s_ 'rpm -q --qf "%{VERSION}" tuxdom-server' 2>/dev/null)" = "0.1.0" ] \
            && ok "the server was put back on 0.1.0 (was $CUR)" \
            || bad "could not put the server back on 0.1.0"
    fi
else
    ok "the server is on 0.1.0 already"
fi

#  Putting the database back to "migration 900 has not run" now means clearing
#  BOTH places that record it: schema_version, and the per-migration ledger that
#  replaced it as the source of truth.  Resetting only the number left the
#  ledger still saying 900 was applied, so the migration was correctly skipped
#  and this test reported that it "did not apply".  The test was measuring its
#  own incomplete reset.
RESET=$(s_ 'PGPASSWORD=$(sed -n "s/^DatabasePassword *= *//p" /etc/tuxdom/server.ini | tr -d \") psql -h localhost -U tuxdom -d tuxdom -tAc "
    ALTER TABLE sd_user DROP COLUMN IF EXISTS upgrade_test_marker;
    UPDATE system_setting SET setting_value = \$\$'"$BASE_SCHEMA"'\$\$ WHERE setting_key = \$\$schema_version\$\$ AND setting_value::int > '"$BASE_SCHEMA"';
    DELETE FROM schema_migration WHERE version > '"$BASE_SCHEMA"';
    select setting_value from system_setting where setting_key = \$\$schema_version\$\$"' 2>/dev/null | tail -1 | tr -d ' ')
if [ "$RESET" = "$BASE_SCHEMA" ]; then
    ok "the database is back at schema $BASE_SCHEMA, so migration $TEST_SCHEMA has somewhere to go"
else
    bad "could not reset the schema for a repeatable run" "schema is now '$RESET'"
fi

# ---------------------------------------------------------------- before
sec "Before the upgrade"

BEFORE_VER=$(s_ 'rpm -q --qf "%{VERSION}-%{RELEASE}" tuxdom-server' 2>/dev/null)
BEFORE_SCHEMA=$(s_ 'PGPASSWORD=$(sed -n "s/^DatabasePassword *= *//p" /etc/tuxdom/server.ini | tr -d \") psql -h localhost -U tuxdom -d tuxdom -tAc "select setting_value from system_setting where setting_key=\$\$schema_version\$\$"' 2>/dev/null | tr -d ' ')
echo "  installed: $BEFORE_VER, schema $BEFORE_SCHEMA"
[ -n "$BEFORE_VER" ] && ok "a packaged server is installed" || bad "no packaged server on $SERVER"

c_ "getent passwd $USER_NAME" >/dev/null 2>&1 \
    && ok "$USER_NAME resolves on the computer" \
    || bad "$USER_NAME does not resolve; the test needs a joined computer"

# ---------------------------------------------------------------- watcher
sec "Upgrading, while watching the computer"

# Sample the computer once a second for the whole upgrade.  "Managed computers
# keep working" is a claim about the middle of the operation, not the end of it,
# and only a sample taken during it can show that.
c_ "nohup sh -c 'for i in \$(seq 1 240); do getent passwd $USER_NAME >/dev/null 2>&1 && echo ok || echo FAIL; sleep 1; done' >/tmp/watch.txt 2>&1 &" >/dev/null 2>&1

put_ "$RPM011" "$SERVER" /root/
UPOUT=$(s_ "tuxdom-server upgrade --to /root/$(basename "$RPM011") 2>&1" 2>&1)
UPRC=$?

printf '%s' "$UPOUT" | grep -q "Upgrade complete" \
    && ok "the upgrade reported success" \
    || bad "the upgrade did not complete" "$(printf '%s' "$UPOUT" | tail -6)"

printf '%s' "$UPOUT" | grep -qE "Backup created|backup:" \
    && ok "a backup was taken before anything changed" \
    || bad "no backup was taken"

printf '%s' "$UPOUT" | grep -q "0.1.0-1.*->.*0.1.1-1" \
    && ok "the version change is reported: $(printf '%s' "$UPOUT" | grep -oE '0\.1\.0[^ ]* *-> *0\.1\.1[^ ]*' | head -1)" \
    || bad "the version change was not reported"

printf '%s' "$UPOUT" | grep -qi "migrated, schema" \
    && ok "the migration is reported: $(printf '%s' "$UPOUT" | grep -oi 'migrated, schema.*' | head -1)" \
    || bad "the migration was not reported" "$(printf '%s' "$UPOUT" | grep -i schema | head -2)"

# ---------------------------------------------------------------- after
sec "After the upgrade"

AFTER_SCHEMA=$(s_ 'PGPASSWORD=$(sed -n "s/^DatabasePassword *= *//p" /etc/tuxdom/server.ini | tr -d \") psql -h localhost -U tuxdom -d tuxdom -tAc "select setting_value from system_setting where setting_key=\$\$schema_version\$\$"' 2>/dev/null | tr -d ' ')
[ "$AFTER_SCHEMA" = "$TEST_SCHEMA" ] \
    && ok "the schema really is at version $TEST_SCHEMA (was $BEFORE_SCHEMA)" \
    || bad "schema is $AFTER_SCHEMA, expected $TEST_SCHEMA"

MARK=$(s_ 'PGPASSWORD=$(sed -n "s/^DatabasePassword *= *//p" /etc/tuxdom/server.ini | tr -d \") psql -h localhost -U tuxdom -d tuxdom -tAc "select upgrade_test_marker from sd_user limit 1"' 2>/dev/null | tr -d ' ')
[ "$MARK" = "applied" ] && ok "the migration's own change is present in the data" \
                        || bad "the migration did not actually run" "marker=$MARK"

s_ 'tuxdom-server status' 2>&1 | grep -q "No problems found" \
    && ok "status reports no problems" \
    || bad "status reports a problem after the upgrade" "$(s_ 'tuxdom-server status' 2>&1 | head -6)"

# ---------------------------------------------------------------- the computer
sec "The computer was not disturbed"

sleep 3
WATCH=$(c_ 'cat /tmp/watch.txt 2>/dev/null' 2>/dev/null)
SAMPLES=$(printf '%s' "$WATCH" | grep -c .)
FAILS=$(printf '%s' "$WATCH" | grep -c FAIL)
if [ "$SAMPLES" -lt 5 ]; then
    bad "the watcher collected only $SAMPLES samples; it proved nothing"
elif [ "$FAILS" -eq 0 ]; then
    ok "$USER_NAME resolved on every one of $SAMPLES samples across the upgrade"
else
    bad "$USER_NAME stopped resolving during the upgrade ($FAILS of $SAMPLES samples failed)"
fi

c_ 'systemctl restart tuxdom-agent' >/dev/null 2>&1
sleep 8
c_ 'journalctl -u tuxdom-agent -n 10 --no-pager' 2>/dev/null | grep -qE "policy updated|policy version" \
    && ok "the computer checks in against the upgraded server" \
    || bad "the computer could not check in after the upgrade"

OUT=$(c_ "python3 /root/login-probe.py $USER_NAME '$USER_PW'" 2>&1)
[ $? -eq 0 ] && ok "a central user logs in after the upgrade -- $OUT" \
             || bad "login failed after the upgrade" "$OUT"

# ---------------------------------------------------------------- interrupted
sec "An upgrade killed partway"

# The property that matters is not that an interrupted upgrade succeeds -- it
# will not -- but that it never leaves a server that runs nothing.  Whichever
# version is installed, the machine must still serve.
s_ "nohup tuxdom-server upgrade --no-backup --to /root/$(basename "$RPM011") >/tmp/up2.log 2>&1 &" >/dev/null 2>&1
sleep 4
s_ 'pkill -9 -f "tuxdom-server upgrade" ; pkill -9 -f "sd-upgrade" ' >/dev/null 2>&1
ok "killed the upgrade mid-flight"

sleep 6
s_ 'systemctl start tuxdom-server >/dev/null 2>&1' || true
READY=0
for i in $(seq 1 30); do
    R=$(s_ "curl -sk -o /dev/null -w '%{http_code}' --max-time 5 -X POST https://127.0.0.1:8443/rest -d '{}'" 2>/dev/null)
    [ "$R" = "200" ] && { READY=1; break; }
    sleep 3
done
NOWVER=$(s_ 'rpm -q --qf "%{VERSION}-%{RELEASE}" tuxdom-server' 2>/dev/null)
if [ "$READY" = 1 ]; then
    ok "the server is serving afterwards, on version $NOWVER"
else
    bad "the server is not serving after an interrupted upgrade" "version now: $NOWVER"
fi
case "$NOWVER" in
    0.1.0-*|0.1.1-*) ok "it is on one whole version or the other, not a mixture" ;;
    *)               bad "unexpected version after interruption: $NOWVER" ;;
esac

# ---------------------------------------------------------------- inside a migration
#
# The section above interrupts the upgrade *command*, which lands almost
# anywhere -- usually in the package install.  This one puts the interruption
# where the claim actually lives: inside a schema migration, mid-transaction.
#
# Timing a kill to hit a migration that takes milliseconds would be a race, and
# a test that only sometimes tests the thing is worse than none.  So the
# migration is made to block instead: another session holds an ACCESS EXCLUSIVE
# lock on the table it alters, so migration 900 stops inside apply() and stays
# there until we choose.  That is a real interruption at a known point.
sec "The interruption lands inside a migration"

MIGVER=$(s_ 'rpm -q --qf "%{VERSION}" tuxdom-server' 2>/dev/null)
if [ "$MIGVER" != "0.1.1" ]; then
    s_ "rpm -Uvh --force /root/$(basename "$RPM011")" >/dev/null 2>&1
    sleep 20
fi
[ "$(s_ 'rpm -q --qf "%{VERSION}" tuxdom-server' 2>/dev/null)" = "0.1.1" ] \
    && ok "0.1.1 is installed, so migration 900 has somewhere to run" \
    || bad "could not get 0.1.1 installed for this section"

#  Killing the psql client is not enough: the backend keeps the lock until the
#  connection actually goes away, and a leftover holder from an earlier run
#  blocks this one -- which looks exactly like the migration failing to apply.
#  It did, once.  So sessions are terminated in the database, both here (in case
#  a previous run left one) and on the way out.
release_lock() {
    psql_ <<'SQL' >/dev/null 2>&1
select pg_terminate_backend(pid) from pg_stat_activity
 where query ilike '%pg_sleep%' or query ilike '%lock table sd_user%';
SQL
}
release_lock
#  NOT a trap of its own -- restore_all calls this.  A third `trap ... EXIT`
#  here would have replaced restore_all exactly as restore_all's own comment
#  describes, undoing the fix two hundred lines above it.

s_ 'systemctl stop tuxdom-server' >/dev/null 2>&1
sleep 3

#  Rewinding to "migration $TEST_SCHEMA has not run" means clearing BOTH places
#  that now record it: the schema_version number, and the per-migration ledger
#  that replaced it as the source of truth.  Clearing only the number left the
#  ledger still saying it had run, so the migrator correctly skipped it and this
#  test reported that it "did not apply" -- measuring its own incomplete rewind
#  rather than the product.
psql_ <<SQL >/dev/null
ALTER TABLE sd_user DROP COLUMN IF EXISTS upgrade_test_marker;
UPDATE system_setting SET setting_value = '$BASE_SCHEMA' WHERE setting_key = 'schema_version';
DELETE FROM schema_migration WHERE version > $BASE_SCHEMA;
SQL
SCHEMA=$(psql_ <<'SQL'
select setting_value from system_setting where setting_key = 'schema_version';
SQL
)
[ "$(printf '%s' "$SCHEMA" | tr -d ' ')" = "$BASE_SCHEMA" ] \
    && ok "the database is back at schema $BASE_SCHEMA" || bad "could not reset the schema" "got '$SCHEMA'"

#  Hold the lock from a detached session so it outlives this ssh.
s_ "cat > /tmp/sd-lock.sql <<'SQL'
begin;
lock table sd_user in access exclusive mode;
select pg_sleep(180);
SQL
nohup sh -c 'PGPASSWORD=\$(sed -n \"s/^DatabasePassword *= *//p\" /etc/tuxdom/server.ini | tr -d \\\") psql -h localhost -U tuxdom -d tuxdom -f /tmp/sd-lock.sql' >/tmp/sd-lock.log 2>&1 &" >/dev/null 2>&1
sleep 4

HELD=$(psql_ <<'SQL'
select count(*) from pg_locks l join pg_class c on c.oid = l.relation
 where c.relname = 'sd_user' and l.mode = 'AccessExclusiveLock' and l.granted;
SQL
)
[ "$(printf '%s' "$HELD" | tr -d ' ')" -ge 1 ] 2>/dev/null \
    && ok "another session holds the table migration 900 alters" \
    || bad "could not take the blocking lock; this section would prove nothing" "held='$HELD'"

s_ 'systemctl start tuxdom-server' >/dev/null 2>&1
sleep 25

BLOCKED=$(psql_ <<'SQL'
select count(*) from pg_stat_activity
 where query ilike '%upgrade_test_marker%' and wait_event_type = 'Lock';
SQL
)
[ "$(printf '%s' "$BLOCKED" | tr -d ' ')" -ge 1 ] 2>/dev/null \
    && ok "the server is stopped inside migration 900, waiting on that lock" \
    || bad "the migration is not blocked where this test needs it" "blocked='$BLOCKED'"

s_ 'systemctl kill -s KILL tuxdom-server; pkill -9 -f catalina' >/dev/null 2>&1
sleep 3
ok "killed the server mid-migration"

release_lock
sleep 3
HELD2=$(psql_ <<'SQL'
select count(*) from pg_locks l join pg_class c on c.oid = l.relation
 where c.relname = 'sd_user' and l.mode = 'AccessExclusiveLock';
SQL
)
[ "$(printf '%s' "$HELD2" | tr -d ' ')" = "0" ] \
    && ok "the blocking lock is released" \
    || bad "the lock is still held; the retry below cannot work" "held='$HELD2'"

#  The claim: a migration is one transaction, so an interruption inside it
#  leaves the database exactly where it was -- not half-migrated.
AFTER=$(psql_ <<'SQL'
select setting_value from system_setting where setting_key = 'schema_version';
SQL
)
[ "$(printf '%s' "$AFTER" | tr -d ' ')" = "$BASE_SCHEMA" ] \
    && ok "the schema is still $BASE_SCHEMA -- the interrupted migration left nothing behind" \
    || bad "the schema is '$AFTER' after an interrupted migration" \
           "it must be $BASE_SCHEMA or $TEST_SCHEMA, never partial"

COL=$(psql_ <<'SQL'
select count(*) from information_schema.columns
 where table_name = 'sd_user' and column_name = 'upgrade_test_marker';
SQL
)
[ "$(printf '%s' "$COL" | tr -d ' ')" = "0" ] \
    && ok "and the column it was adding does not exist -- the transaction rolled back whole" \
    || bad "a partially applied migration left its column behind" "count='$COL'"

s_ 'systemctl start tuxdom-server' >/dev/null 2>&1
sleep 30
FINAL=$(psql_ <<'SQL'
select setting_value from system_setting where setting_key = 'schema_version';
SQL
)
[ "$(printf '%s' "$FINAL" | tr -d ' ')" = "$TEST_SCHEMA" ] \
    && ok "starting again applies migration $TEST_SCHEMA cleanly" \
    || bad "the migration did not apply on the retry" "schema is '$FINAL'"

READY2=0
for i in $(seq 1 30); do
    R=$(s_ "curl -sk -o /dev/null -w '%{http_code}' --max-time 5 -X POST https://127.0.0.1:8443/rest -d '{}'" 2>/dev/null)
    [ "$R" = "200" ] && { READY2=1; break; }
    sleep 3
done
[ "$READY2" = 1 ] && ok "and the server is serving again" || bad "the server did not come back"


#  Explicit, as well as the EXIT trap.  A trap that is cleared, replaced, or
#  never reached leaves the server claiming schema 900 forever, and the next
#  person to start it gets a refusal to migrate that has nothing to do with
#  what they changed.  Cheap to call twice; expensive to skip once.
restore_server_db

echo
echo "======================================================================"
echo "  PASS: $PASS    FAIL: $FAIL"
echo "======================================================================"
[ "$FAIL" -eq 0 ]
