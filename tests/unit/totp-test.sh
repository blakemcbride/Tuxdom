#!/usr/bin/env bash
#
# TOTP against RFC 6238's own published test vectors.
#
# The vectors are the point.  An implementation that is self-consistent but
# disagrees with the RFC produces codes no authenticator application will ever
# match, and the failure appears as "the user typed the wrong code" -- which is
# indistinguishable from the user having typed the wrong code.  Checking against
# numbers published by someone else is the only way to know.
#
# The published vectors are 8 digits; this implementation produces 6, which is
# the same dynamic truncation with a smaller modulus, so the expected values are
# the last six digits of the published ones.
#
# Usage:  tests/unit/totp-test.sh
#
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
CLASSES="$REPO/admin/work/exploded/WEB-INF/classes"
CP="$CLASSES:$REPO/admin/libs/Kiss.jar"

[ -d "$CLASSES" ] || { echo "no compiled classes at $CLASSES -- run ./bld build in admin/ first"; exit 1; }

OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT

javac -cp "$CP" -d "$OUT" "$HERE/TotpVectors.java" 2>&1 || exit 1
java -cp "$CP:$OUT" TotpVectors
