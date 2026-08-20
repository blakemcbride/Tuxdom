#!/usr/bin/env bash
#
# Build the tuxdom client .deb from the working tree.
#
# Must run on a Debian or Ubuntu machine -- the package build needs dpkg-buildpackage
# and the Debian toolchain.  tests/vm/README.md describes standing one up.
#
# Like the RPM build, this stages only what the package builds from: shipping
# the whole tree would put the server's application.ini -- which holds a
# database password -- into a source tarball that gets copied around.
#
# Usage:  packaging/client-deb/build-client-deb.sh [output-directory]
#
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="0.1.0"
NAME="tuxdom-client"
OUT="${1:-$REPO/packaging/client-deb/out}"

command -v dpkg-buildpackage >/dev/null 2>&1 \
    || { echo "dpkg-buildpackage not found -- run this on a Debian/Ubuntu machine (see tests/vm/README.md)" >&2; exit 1; }

TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT

STAGE="$TOP/$NAME-$VERSION"
mkdir -p "$STAGE"
mkdir -p "$OUT"

cp -a "$REPO/client" "$STAGE/"
mkdir -p "$STAGE/docs"
cp -a "$REPO/docs/tuxdom.8" "$STAGE/docs/" 2>/dev/null || true
cp -a "$REPO/packaging/client-deb/debian" "$STAGE/"
rm -rf "$STAGE/client/build" "$STAGE/client/selinux/tmp" "$STAGE/client/selinux"/*.pp

echo "Building $NAME-$VERSION..."
( cd "$STAGE" && dpkg-buildpackage -us -uc -b )

find "$TOP" -maxdepth 1 -name '*.deb' -exec cp {} "$OUT/" \;
echo
echo "Built:"
find "$OUT" -name "*.deb" -newer "$STAGE/debian/control" -print 2>/dev/null || ls "$OUT"/*.deb
