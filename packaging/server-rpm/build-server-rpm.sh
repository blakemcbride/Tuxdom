#!/usr/bin/env bash
#
# Build the tuxdom server RPM from the working tree.
#
# The application is built HERE, before rpmbuild runs, rather than in the spec's
# %build.  Kiss builds with its own "bld" tool, which downloads the framework's
# dependencies on first use; a spec that did that would need network access
# inside the build root, which a clean rpmbuild deliberately does not have.
# Building first and staging the result keeps the spec to installing files.
#
# Usage:  packaging/server-rpm/build-server-rpm.sh [output-directory]
#
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="0.1.0"
NAME="tuxdom-server"
OUT="${1:-$REPO/packaging/server-rpm/out}"

TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS} "$OUT"

# --- validate the Tomcat configuration ---------------------------------------
#
# server.xml is not parsed until Tomcat starts, which on a packaged server is
# after installation on someone else's machine.  A malformed file there is a
# server that installs cleanly and then refuses to start.  XML also forbids "--"
# inside a comment, which is easy to write by accident in ordinary prose and
# produced exactly that failure once.
python3 - "$REPO/packaging/server-files/server.xml" <<'PY' || exit 1
import re, sys, xml.dom.minidom
path = sys.argv[1]
try:
    xml.dom.minidom.parse(path)
except Exception as e:
    sys.exit("%s is not valid XML: %s" % (path, e))
for m in re.finditer(r"<!--(.*?)-->", open(path).read(), re.S):
    if "--" in m.group(1):
        sys.exit("%s: '--' inside an XML comment is illegal:\n  %s"
                 % (path, m.group(1).strip()[:160]))
print("server.xml: valid")
PY

# --- build the application ---------------------------------------------------

echo "Building the application..."
( cd "$REPO/admin" && ./bld war ) >/dev/null || { echo "./bld war failed" >&2; exit 1; }

WAR="$REPO/admin/work/Kiss.war"
[ -f "$WAR" ] || { echo "expected $WAR after ./bld war" >&2; exit 1; }

TOMCAT="$REPO/admin/tomcat"
[ -d "$TOMCAT/lib" ] || { echo "no Tomcat at $TOMCAT -- run ./bld build in admin/ first" >&2; exit 1; }

# --- stage -------------------------------------------------------------------
#
# Only what the package installs.  In particular application.ini is NOT staged:
# it holds the development database password, and a source tarball is exactly
# the kind of thing that gets copied somewhere less careful.

STAGE="$TOP/$NAME-$VERSION"
mkdir -p "$STAGE/stage" "$STAGE/admin" "$STAGE/packaging" "$STAGE/docs"

cp "$WAR" "$STAGE/stage/tuxdom.war"

# Tomcat: bin, lib and conf only.  Its webapps (docs, examples, manager) are
# left behind on purpose -- see the spec.
mkdir -p "$STAGE/stage/tomcat"
cp -a "$TOMCAT/bin"  "$STAGE/stage/tomcat/"
cp -a "$TOMCAT/lib"  "$STAGE/stage/tomcat/"
cp -a "$TOMCAT/conf" "$STAGE/stage/tomcat/"
# The development tree's Tomcat has been run; its conf may carry local edits and
# its Catalina/ directory holds generated per-host state.  Neither belongs in a
# package.
rm -rf "$STAGE/stage/tomcat/conf/Catalina"

cp "$REPO/admin/schema.sql"          "$STAGE/admin/"
mkdir -p "$STAGE/admin/bin"
cp "$REPO/admin/bin/tuxdom-server" "$STAGE/admin/bin/"
cp -a "$REPO/packaging/server-files"       "$STAGE/packaging/"
cp "$REPO/docs/tuxdom-server.8" "$STAGE/docs/"

tar -C "$TOP" -czf "$TOP/SOURCES/$NAME-$VERSION.tar.gz" "$NAME-$VERSION"
cp "$REPO/packaging/server-rpm/$NAME.spec" "$TOP/SPECS/"
cp "$REPO/packaging/server-files/tuxdom-server.sysusers" "$TOP/SOURCES/"

echo "Building $NAME-$VERSION..."
rpmbuild --define "_topdir $TOP" -bb "$TOP/SPECS/$NAME.spec"

find "$TOP/RPMS" -name '*.rpm' -exec cp {} "$OUT/" \;
echo
echo "Built:"
ls -1 "$OUT"/*.rpm
