#!/usr/bin/env bash
#
# Build the tuxdom server .deb from the working tree.
#
# Must run on a Debian or Ubuntu machine -- the package build needs
# dpkg-buildpackage.  tests/vm/README.md describes standing one up.
#
# The application is built here rather than in debian/rules, for the same reason
# the RPM builds it in its script: Kiss builds with its own "bld" tool, which
# downloads the framework's dependencies on first use, and a package build
# should not need the network.
#
# Usage:  packaging/server-deb/build-server-deb.sh [output-directory]
#
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="0.1.0"
NAME="tuxdom-server"
OUT="${1:-$REPO/packaging/server-deb/out}"

command -v dpkg-buildpackage >/dev/null 2>&1 \
    || { echo "dpkg-buildpackage not found -- run this on a Debian/Ubuntu machine" >&2; exit 1; }

# server.xml is not parsed until Tomcat starts, which on a packaged server is
# after installation on someone else's machine.  XML also forbids "--" inside a
# comment, which is easy to write by accident and produced exactly that failure
# once.
python3 - "$REPO/packaging/server-files/server.xml" <<'PY' || exit 1
import re, sys, xml.dom.minidom
path = sys.argv[1]
try:
    xml.dom.minidom.parse(path)
except Exception as e:
    sys.exit("%s is not valid XML: %s" % (path, e))
for m in re.finditer(r"<!--(.*?)-->", open(path).read(), re.S):
    if "--" in m.group(1):
        sys.exit("%s: '--' inside an XML comment is illegal" % path)
print("server.xml: valid")
PY

TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT
mkdir -p "$OUT"

echo "Building the application..."
( cd "$REPO/admin" && ./bld war ) >/dev/null || { echo "./bld war failed" >&2; exit 1; }

WAR="$REPO/admin/work/Kiss.war"
[ -f "$WAR" ] || { echo "expected $WAR after ./bld war" >&2; exit 1; }
TOMCAT="$REPO/admin/tomcat"
[ -d "$TOMCAT/lib" ] || { echo "no Tomcat at $TOMCAT -- run ./bld build in admin/ first" >&2; exit 1; }

# Stage only what the package installs.  application.ini is NOT staged: it holds
# the development database password, and a source tree is exactly the sort of
# thing that gets copied somewhere less careful.
STAGE="$TOP/$NAME-$VERSION"
mkdir -p "$STAGE/stage/tomcat" "$STAGE/admin/bin" "$STAGE/packaging" "$STAGE/docs"

cp "$WAR" "$STAGE/stage/tuxdom.war"
cp -a "$TOMCAT/bin"  "$STAGE/stage/tomcat/"
cp -a "$TOMCAT/lib"  "$STAGE/stage/tomcat/"
cp -a "$TOMCAT/conf" "$STAGE/stage/tomcat/"
rm -rf "$STAGE/stage/tomcat/conf/Catalina"

cp "$REPO/admin/schema.sql"               "$STAGE/admin/"
cp "$REPO/admin/bin/tuxdom-server" "$STAGE/admin/bin/"
cp -a "$REPO/packaging/server-files"            "$STAGE/packaging/"
cp "$REPO/docs/tuxdom-server.8"    "$STAGE/docs/"
cp -a "$REPO/packaging/server-deb/debian" "$STAGE/"

echo "Building $NAME-$VERSION..."
( cd "$STAGE" && dpkg-buildpackage -us -uc -b )

find "$TOP" -maxdepth 1 -name '*.deb' -exec cp {} "$OUT/" \;
echo
echo "Built:"
ls -1 "$OUT"/*.deb
