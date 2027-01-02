#!/usr/bin/env bash
# server-tests.sh -- run every report server test with the Python and SQLite
# of one supported distribution. It installs packages, so it only runs in a
# throwaway container, as root:
#
#   docker run --rm -v "$PWD:/src:ro" debian:trixie     /src/scripts/server-tests.sh debian
#   docker run --rm -v "$PWD:/src:ro" ubuntu:24.04      /src/scripts/server-tests.sh debian
#   docker run --rm -v "$PWD:/src:ro" fedora:latest     /src/scripts/server-tests.sh fedora
#   docker run --rm -v "$PWD:/src:ro" archlinux:latest  /src/scripts/server-tests.sh arch
#
# The tests themselves run as an unprivileged user, like the server does:
# test_server.sh skips its unwritable-database test as root.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK=/tmp/server-tests

fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

if [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ]; then
    fail "refusing to run outside a container (see the usage at the top)"
fi
[ "$(id -u)" -eq 0 ] || fail "must run as root"

case "${1-}" in
debian)
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends python3 curl >/dev/null
    ;;
fedora)
    dnf install -y -q python3 curl util-linux >/dev/null
    ;;
arch)
    # Python's sqlite3 module needs sqlite; Arch's python only suggests it.
    pacman -Syu --noconfirm --noprogressbar --needed python sqlite curl >/dev/null
    ;;
*)
    fail "usage: server-tests.sh debian|fedora|arch"
    ;;
esac

# A copy, because the source is mounted read-only and Python writes its
# bytecode cache next to the modules it imports.
mkdir "$WORK"
cp -R "$SRC/server" "$WORK/"
chown -R 65534:65534 "$WORK"
cd "$WORK"

python3 -c 'import platform, sqlite3
print("Python", platform.python_version(), "SQLite", sqlite3.sqlite_version)'

failed=()
for t in server/test_server.sh server/test_*_unit.py; do
    printf '\n=== %s\n' "$t"
    case "$t" in
    *.py) cmd=(python3 "$t") ;;
    *)    cmd=("./$t") ;;
    esac
    # Group 1 exists on all of them; the unix socket test needs a second group.
    setpriv --reuid=65534 --regid=65534 --groups=1 \
        env HOME="$WORK" "${cmd[@]}" || failed+=("$t")
done

echo
[ "${#failed[@]}" -eq 0 ] || fail "${failed[*]}"
echo "all server tests passed"
