#!/bin/sh
# Project Airlock release matrix builder (Phase 11).
#
# Usage:
#   sh scripts/release.sh [VERSION] [--archive]
#
# Builds every supported platform with deterministic flags:
#   linux/amd64  linux/arm64  windows/amd64  darwin/amd64  darwin/arm64
#
# Output (dist/):
#   airlock-<os>-<arch>[.exe]             raw binaries (--no-archive)
#   airlock-<VERSION>-<os>-<arch>.tar.gz bundles (--archive)
#   SHA256SUMS.txt                        sha256sum -c compatible checksums
#
# NOTE: cross-compilation verifies that each target COMPILES and links.
# Runtime behaviour is only tested natively (linux/amd64 on this VM).
# See scripts/RELEASE-PREPARATION.md for the matrix and verification status.
# This script never publishes, pushes, or uploads anything.

set -eu

VERSION="${1:-dev}"
ARCHIVE=0
if [ "${2:-}" = "--archive" ]; then ARCHIVE=1; fi

cd "$(dirname "$0")/.." || exit 1
DIST="$(pwd)/dist"

# Offline, static, deterministic: no cgo, no module downloads, no build cache
# path leakage (-trimpath), no debug sections (-s -w).
export CGO_ENABLED=0
export GOPROXY=off

GO="${GO:-go}"
LDFLAGS="-s -w -X airlock/internal/report.Version=$VERSION"
PLATFORMS="linux/amd64 linux/arm64 windows/amd64 darwin/amd64 darwin/arm64"

rm -rf "$DIST"
mkdir -p "$DIST"

echo "== Project Airlock release matrix (VERSION=$VERSION) =="
echo "toolchain: $($GO version)"
echo "flags:     CGO_ENABLED=0 GOPROXY=off -trimpath -ldflags $LDFLAGS"
echo

for p in $PLATFORMS; do
    os=${p%/*}
    arch=${p#*/}
    bin="airlock-$os-$arch"
    [ "$os" = windows ] && bin="$bin.exe"
    echo "-- building $os/$arch -> dist/$bin"
    GOOS="$os" GOARCH="$arch" "$GO" build -trimpath -ldflags "$LDFLAGS" \
        -o "$DIST/$bin" ./cmd/airlock
done

echo
echo "== compiled artifacts =="
if command -v file >/dev/null 2>&1; then
    for f in "$DIST"/airlock-*; do
        printf '  %-34s %s\n' "$(basename "$f")" "$(file -b "$f")"
    done
else
    ls -l "$DIST"
fi

if [ "$ARCHIVE" = 1 ]; then
    # dist/ was cleared at startup, so the staging tree is always fresh.
    stage="$DIST/stage"
    mkdir -p "$stage"
    for p in $PLATFORMS; do
        os=${p%/*}
        arch=${p#*/}
        name="airlock-$VERSION-$os-$arch"
        dir="$stage/$name"
        mkdir -p "$dir"
        bin="airlock-$os-$arch"
        [ "$os" = windows ] && bin="$bin.exe"
        cp "$DIST/$bin" "$dir/$bin"
        cp LICENSE "$dir/LICENSE"
        # BUILD-INFO carries no timestamp, so tarballs stay reproducible.
        {
            echo "program:  airlock"
            echo "version:  $VERSION"
            echo "goos:     $os"
            echo "goarch:   $arch"
            echo "toolchain: $($GO version 2>/dev/null || echo go)"
            echo "flags:    CGO_ENABLED=0 GOPROXY=off -trimpath -ldflags $LDFLAGS"
            echo "note:     cross-compiled target; runtime testing is native-only"
        } > "$dir/BUILD-INFO"
        # Reproducible tar: fixed owner, numeric ids, epoch mtime, gzip -n.
        ( cd "$stage" && tar --sort=name --format=gnu --owner=0 --group=0 --numeric-owner \
            --mtime='UTC 1970-01-01' -cf - "$name" ) | gzip -n > "$DIST/$name.tar.gz"
    done
rm -r "$stage"
    ( cd "$DIST" && sha256sum airlock-"$VERSION"-*.tar.gz > SHA256SUMS.txt )
else
    ( cd "$DIST" && sha256sum airlock-* > SHA256SUMS.txt )
fi

echo
echo "== checksums (dist/SHA256SUMS.txt) =="
cat "$DIST/SHA256SUMS.txt"
echo
echo "verify:  cd dist && sha256sum -c SHA256SUMS.txt"
echo "smoke:   make smoke   (native linux/amd64 runtime test)"
echo "repro:   make repro   (byte-identical rebuild proof)"
