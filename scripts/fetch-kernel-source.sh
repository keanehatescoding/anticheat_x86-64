#!/bin/bash
# fetch-kernel-source.sh -- downloads a kernel.org source tarball, checks it
# against the sha256 pinned below, and unpacks it to DESTDIR/linux-VERSION.
#
# Usage: scripts/fetch-kernel-source.sh VERSION DESTDIR
#
# The hash is pinned here because sha256sums.asc comes from the same server
# as the tarball: comparing the two only catches a damaged download. To add
# a version, check the maintainer's signature once, then pin the result:
#   gpg --locate-external-keys gregkh@kernel.org torvalds@kernel.org
#   xz -dc linux-VERSION.tar.xz | gpg --verify linux-VERSION.tar.sign -
#   sha256sum linux-VERSION.tar.xz
# and compare the key's fingerprint with https://www.kernel.org/signature.html
set -euo pipefail

if [ $# -ne 2 ]; then
    echo "usage: $0 VERSION DESTDIR" >&2
    exit 2
fi
version=$1
destdir=$2

case "$version" in
    # Signed by Greg Kroah-Hartman, 647F28654894E3BD457199BE38DBBDC86092693E
    6.12) sha256=b1a2562be56e42afb3f8489d4c2a7ac472ac23098f1ef1c1e40da601f54625eb ;;
    *)
        echo "$0: no pinned sha256 for linux-$version" >&2
        exit 2
        ;;
esac

tarball="$destdir/linux-$version.tar.xz"
trap 'rm -f "$tarball"' EXIT

# Download to a file rather than piping into tar. cdn.kernel.org has failed
# mid-transfer with an HTTP/2 PROTOCOL_ERROR, which curl only retries with
# --retry-all-errors, and a retry restarts from byte 0: in a pipe, tar would
# get the whole file appended to the partial one.
curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors -o "$tarball" \
    "https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-$version.tar.xz"
echo "$sha256  $tarball" | sha256sum -c -
tar -xJf "$tarball" -C "$destdir"
