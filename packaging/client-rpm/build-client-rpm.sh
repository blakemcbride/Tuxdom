#!/usr/bin/env bash
#
# Build the tuxdom client RPM from the working tree.
#
# Builds into a scratch topdir rather than ~/rpmbuild so a build here never
# collides with anything else the developer has in progress.
#
# Usage:  packaging/client-rpm/build-client-rpm.sh [output-directory]
#
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
VERSION="0.1.0"
NAME="tuxdom-client"
OUT="${1:-$REPO/packaging/client-rpm/out}"

TOP="$(mktemp -d)"
trap 'rm -rf "$TOP"' EXIT

mkdir -p "$TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}
mkdir -p "$OUT"

# Stage only what the package actually builds from.  Shipping the whole tree
# would put the server's application.ini -- which holds a database password --
# inside a source tarball that gets copied around.
STAGE="$TOP/$NAME-$VERSION"
mkdir -p "$STAGE"
cp -a "$REPO/client" "$STAGE/"
mkdir -p "$STAGE/docs"
cp -a "$REPO/docs/tuxdom.8" "$STAGE/docs/" 2>/dev/null || true
rm -rf "$STAGE/client/build" "$STAGE/client/selinux/tmp" "$STAGE/client/selinux"/*.pp

tar -C "$TOP" -czf "$TOP/SOURCES/$NAME-$VERSION.tar.gz" "$NAME-$VERSION"
cp "$REPO/packaging/client-rpm/$NAME.spec" "$TOP/SPECS/"

echo "Building $NAME-$VERSION..."
rpmbuild --define "_topdir $TOP" -bb "$TOP/SPECS/$NAME.spec"

find "$TOP/RPMS" -name '*.rpm' -exec cp {} "$OUT/" \;
echo
echo "Built:"
ls -1 "$OUT"/*.rpm
