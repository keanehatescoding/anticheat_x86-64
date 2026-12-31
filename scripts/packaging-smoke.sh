#!/usr/bin/env bash
# packaging-smoke.sh -- build, lint, install, exercise and remove the
# packages of one distribution. It replaces system files (`uname`) and
# installs kernel headers, so it only runs in a throwaway container, as root:
#
#   docker run --rm -v "$PWD:/src:ro" debian:trixie       /src/scripts/packaging-smoke.sh debian
#   docker run --rm -v "$PWD:/src:ro" ubuntu:26.04        /src/scripts/packaging-smoke.sh debian
#   docker run --rm -v "$PWD:/src:ro" fedora:latest       /src/scripts/packaging-smoke.sh fedora
#   docker run --rm -v "$PWD:/src:ro" archlinux:base-devel /src/scripts/packaging-smoke.sh arch
#
# It builds from the working tree, uncommitted changes included. DKMS
# really builds and signs the module, against the distribution's own kernel
# headers. Not covered, because a container can't: loading the module, real
# Secure Boot enrollment, and running the service under systemd.
set -euo pipefail

SRC="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DISTRO="${1-}"
WORK=/tmp/packaging-smoke
HELPER=/usr/lib/hypranticheat/dkms-helper.sh
CERT=/var/lib/anticheat/mok/mok.der

step() { printf '\n=== %s\n' "$*"; }
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }
# Usage: expect DESCRIPTION COMMAND...
expect() {
    local what="$1"
    shift
    "$@" || fail "$what"
    echo "ok: $what"
}

if [ ! -e /.dockerenv ] && [ ! -e /run/.containerenv ]; then
    fail "refusing to run outside a container (see the usage at the top)"
fi
[ "$(id -u)" -eq 0 ] || fail "must run as root"
[ ! -e "$WORK" ] || fail "$WORK already exists; use a fresh container"

VERSION="$(awk -F'"' '/^PACKAGE_VERSION=/{print $2}' "$SRC/dkms.conf")"
TOPDIR="anticheat_x86-64-$VERSION"
mkdir -p "$WORK/out"

# ---- per-distribution steps ---------------------------------------------

# Each defines: setup (tools), build (packages into $WORK/out, and lint),
# install_pkgs / reinstall_dkms / remove_pkgs, and install_headers.

debian_setup() {
    export DEBIAN_FRONTEND=noninteractive
    # The slim images drop /usr/share/doc, which would hide missing docs.
    rm -f /etc/dpkg/dpkg.cfg.d/docker
    apt-get update -qq
    apt-get install -y -qq --no-install-recommends \
        git build-essential debhelper lintian dkms python3 curl openssl kmod \
        systemd >/dev/null
}
debian_build() {
    cd "$WORK/$TOPDIR"
    cp -a packaging/debian debian
    dpkg-buildpackage -us -uc -b
    cp ../*.deb "$WORK/out/"
    # Ubuntu's lintian wants an Ubuntu release name in the changelog, which
    # only matters for an upload to its archive.
    lintian --allow-root --fail-on error --info \
        --suppress-tags bad-distribution-in-changes-file ../*.changes
}
debian_install_pkgs() { apt-get install -y --no-install-recommends "$WORK"/out/*.deb; }
debian_reinstall_dkms() {
    apt-get install -y --reinstall "$WORK"/out/hypranticheat-dkms_*.deb
}
debian_install_headers() {
    local pkg
    # Ubuntu 24.04's original kernel (6.8) is older than the module supports.
    # shellcheck source=/dev/null
    pkg="$(. /etc/os-release
        [ "$ID" = ubuntu ] && echo "linux-headers-generic-hwe-$VERSION_ID" ||
            echo linux-headers-amd64)"
    apt-get install -y -qq --no-install-recommends "$pkg" >/dev/null
}
debian_remove_pkgs() {
    apt-get purge -y hypranticheat hypranticheat-dkms hypranticheat-server
}

fedora_setup() {
    dnf install -y -q git gcc make rpm-build rpmlint systemd-rpm-macros \
        dkms python3 curl openssl kmod systemd util-linux-script >/dev/null
}
fedora_build() {
    local top="$WORK/rpmbuild"
    mkdir -p "$top/SOURCES"
    cp "$WORK/src.tar.gz" "$top/SOURCES/v$VERSION.tar.gz"
    rpmbuild -ba --define "_topdir $top" \
        "$WORK/$TOPDIR/packaging/fedora/hypranticheat.spec"
    find "$top/RPMS" -name '*.rpm' ! -name '*-debug*' -exec cp -t "$WORK/out" {} +
    rpmlint -r "$SRC/packaging/fedora/hypranticheat.rpmlintrc" "$WORK"/out/*.rpm
}
fedora_install_pkgs() { dnf install -y "$WORK"/out/*.rpm; }
fedora_reinstall_dkms() { dnf reinstall -y "$WORK"/out/hypranticheat-dkms-*.rpm; }
fedora_install_headers() { dnf install -y -q kernel-devel >/dev/null; }
fedora_remove_pkgs() {
    dnf remove -y hypranticheat hypranticheat-dkms hypranticheat-server
}

arch_setup() {
    # The container image leaves out docs, which would hide missing ones.
    sed -i '/^NoExtract/d' /etc/pacman.conf
    pacman -Syu --noconfirm --needed git dkms namcap python curl openssl >/dev/null
    useradd -m builder
}
arch_build() {
    local dir="$WORK/aur"
    cp -a "$WORK/$TOPDIR/packaging/aur" "$dir"
    # Same name as the source= entry, so makepkg doesn't download it.
    cp "$WORK/src.tar.gz" "$dir/hypranticheat-$VERSION.tar.gz"
    chown -R builder "$dir"
    cd "$dir"
    # makepkg refuses to run as root. --skipinteg: the declared checksum, if
    # any, is of the release tarball, not of this one.
    runuser -u builder -- makepkg --skipinteg --noconfirm
    runuser -u builder -- makepkg --printsrcinfo > "$WORK/srcinfo"
    expect ".SRCINFO is in sync with PKGBUILD" diff "$WORK/srcinfo" .SRCINFO
    rm -f ./*-debug-*.pkg.tar.*
    cp ./*.pkg.tar.* "$WORK/out/"
    namcap PKGBUILD "$WORK"/out/*.pkg.tar.* | tee "$WORK/namcap"
    # namcap exits 0 whatever it finds.
    expect "namcap reports no errors" sh -c "! grep ' E: ' '$WORK/namcap'"
}
arch_install_pkgs() { pacman -U --noconfirm "$WORK"/out/*.pkg.tar.*; }
arch_reinstall_dkms() {
    pacman -U --noconfirm "$WORK"/out/hypranticheat-dkms-*.pkg.tar.*
}
arch_install_headers() { pacman -S --noconfirm linux-headers >/dev/null; }
arch_remove_pkgs() {
    pacman -Rn --noconfirm hypranticheat hypranticheat-dkms hypranticheat-server
}

case "$DISTRO" in
    debian|fedora|arch) ;;
    *) fail "usage: $0 debian|fedora|arch" ;;
esac

# ---- checks -------------------------------------------------------------

mode_owner() { stat -c '%a %U:%G' "$1"; }
expect_mode() {
    expect "$1 is $2" test "$(mode_owner "$1")" = "$2"
}
module_built() { [[ "$(dkms status -m anticheat -v "$VERSION")" == *": installed"* ]]; }

check_server() {
    local unit=/usr/lib/systemd/system/ac_server.service
    local env=/etc/anticheat/ac_server.env
    local lib=/usr/lib/hypranticheat-server
    local state=/var/lib/hypranticheat-server
    local port=8787 log="$WORK/server.log" key pid i code=

    # `verify` also complains about other units in a bare container.
    systemd-analyze verify "$unit" >"$WORK/verify" 2>&1 || true
    if grep ac_server "$WORK/verify"; then fail "systemd-analyze verify"; fi
    echo "ok: systemd accepts the unit"
    expect "ac_server is not enabled" test ! -e \
        /etc/systemd/system/multi-user.target.wants/ac_server.service
    expect "service user exists" id anticheat
    expect_mode /etc/anticheat "750 root:root"
    expect_mode "$env" "600 root:root"
    expect "server does not own the daemon's state" \
        test "$(stat -c %U /var/lib/anticheat)" = root

    # Start it the way the unit does, minus the sandbox.
    install -d -m 0700 -o anticheat -g anticheat "$state"
    local cmd
    cmd="$(sed -n '/^ExecStart=/,/[^\\]$/p' "$unit" | sed 's/^ExecStart=//; s/\\$//' | tr '\n' ' ')"
    expect "refuses to start without keys" \
        sh -c "! setpriv --reuid=anticheat --regid=anticheat --clear-groups $cmd >'$log' 2>&1"
    expect "says why" grep -q "refusing to start" "$log"

    key="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
    # shellcheck disable=SC2086  # $cmd is a command line
    AC_SERVER_REPORT_KEY="$key" AC_SERVER_ADMIN_KEY="admin-$key" \
        setpriv --reuid=anticheat --regid=anticheat --clear-groups $cmd >"$log" 2>&1 &
    pid=$!
    for ((i = 0; i < 50; i++)); do
        code="$(curl -s -o /dev/null -w '%{http_code}' "http://127.0.0.1:$port/" || true)"
        [ "$code" != 000 ] && break
        kill -0 "$pid" 2>/dev/null || break
        sleep 0.2
    done
    [ "$code" != 000 ] || { cat "$log"; fail "server did not answer"; }
    echo "ok: server answers from $lib (HTTP $code)"
    expect "database is in the server's own directory" test -e "$state/ac_server.db"
    # setpriv execs the server, so this is its own pid.
    kill -TERM "$pid"
    expect "server exits cleanly on SIGTERM" wait "$pid"
}

# Secure Boot enrollment with a stand-in mokutil that says Secure Boot is on
# and the key is not trusted, and records whether it was asked to import.
check_mok() {
    cat > /usr/bin/mokutil <<-SH
	#!/bin/sh
	case "\$1" in
	    --sb-state) echo "SecureBoot enabled" ;;
	    --test-key) [ -e $WORK/enrolled ] && echo "\$2 is already enrolled" ;;
	    --import) touch $WORK/imported ;;
	esac
	exit 0
	SH
    chmod 755 /usr/bin/mokutil

    "$HELPER" enroll-mok </dev/null >"$WORK/mok"
    expect "without a terminal, prints the command" grep -q "mokutil --import $CERT" "$WORK/mok"
    expect "without a terminal, does not prompt" test ! -e "$WORK/imported"
    script -qec "$HELPER enroll-mok --no-prompt" /dev/null </dev/null
    expect "--no-prompt does not prompt" test ! -e "$WORK/imported"
    script -qec "$HELPER enroll-mok" /dev/null </dev/null
    expect "on a terminal, starts the enrollment" test -e "$WORK/imported"
    rm "$WORK/imported"
    touch "$WORK/enrolled"
    script -qec "$HELPER enroll-mok" /dev/null </dev/null
    expect "an enrolled key is left alone" test ! -e "$WORK/imported"
}

# ---- run ----------------------------------------------------------------

step "Installing build tools"
"${DISTRO}_setup"

step "Packing the source tree as $TOPDIR"
# Named like GitHub's release tarball, which may not exist yet.
git -c safe.directory='*' -C "$SRC" ls-files -z -co --exclude-standard |
    while IFS= read -r -d '' f; do
        # Tracked but deleted in the working tree
        [ ! -e "$SRC/$f" ] || printf '%s\0' "$f"
    done > "$WORK/files"
[ -s "$WORK/files" ] || fail "no source files found in $SRC"
tar -C "$SRC" --null -T "$WORK/files" --owner=0 --group=0 \
    --transform "s,^,$TOPDIR/," -czf "$WORK/src.tar.gz"
tar -C "$WORK" -xzf "$WORK/src.tar.gz"

step "Building and linting"
"${DISTRO}_build"
cd /
ls -l "$WORK/out"

step "Installing without kernel headers"
expect "no headers for the running kernel yet" \
    test ! -e "/lib/modules/$(uname -r)/build/include"
"${DISTRO}_install_pkgs" 2>&1 | tee "$WORK/install.log"
expect "DKMS build was deferred" grep -q "module build deferred" "$WORK/install.log"
expect "module is registered with DKMS" \
    grep -q anticheat <(dkms status -m anticheat -v "$VERSION")
# A stand-in dkms whose module is built but can't be installed.
mkdir "$WORK/fakebin"
cat > "$WORK/fakebin/dkms" <<SH
#!/bin/sh
[ "\$1" = status ] && { echo "anticheat/$VERSION, $(uname -r), $(uname -m): built"; exit 0; }
exit 6
SH
chmod 755 "$WORK/fakebin/dkms"
rc=0
PATH="$WORK/fakebin:$PATH" "$HELPER" install "$VERSION" >"$WORK/built.log" 2>&1 || rc=$?
expect "failing to install a built module is an error, not a deferral" test "$rc" -eq 6
expect "daemon runs" anticheat --help >/dev/null
expect_mode /usr/bin/anticheat "711 root:root"
expect_mode /var/lib/anticheat/mok "700 root:root"

if [ "$DISTRO" = debian ]; then
    info=/var/lib/dpkg/info/hypranticheat-server
    expect "a running server is restarted on upgrade" \
        grep -q '_dh_action=restart' "$info.postinst"
    expect "the server is stopped on removal" \
        grep -q "deb-systemd-invoke stop 'ac_server.service'" "$info.prerm"
fi

step "Report server"
check_server

step "Installing with kernel headers"
"${DISTRO}_install_headers"
# The container runs the host's kernel, which has no headers here. Report
# the distribution's kernel instead, as if it were the one running.
KVER="$(basename "$(dirname "$(find /lib/modules/ /usr/src/kernels/ \
    -maxdepth 2 -name build 2>/dev/null | head -1)")" 2>/dev/null || true)"
if [ -z "$KVER" ] || [ "$KVER" = . ]; then
    # Fedora: the link in /lib/modules belongs to kernel-core.
    KVER="$(find /usr/src/kernels/ -mindepth 1 -maxdepth 1 -printf '%f\n' 2>/dev/null | head -1)"
    [ -n "$KVER" ] || fail "no kernel headers were installed"
    mkdir -p "/lib/modules/$KVER"
    ln -s "/usr/src/kernels/$KVER" "/lib/modules/$KVER/build"
fi
echo "headers for $KVER"
mv /usr/bin/uname /usr/bin/uname.real
cat > /usr/bin/uname <<SH
#!/bin/sh
[ "\$*" = -r ] && exec echo "$KVER"
exec /usr/bin/uname.real "\$@"
SH
chmod 755 /usr/bin/uname
"${DISTRO}_reinstall_dkms" 2>&1 | tee "$WORK/reinstall.log"
module_built || { cat /var/lib/dkms/anticheat/"$VERSION"/{build,*/*/log}/make.log 2>/dev/null || true
                  fail "module was not built and installed"; }
echo "ok: module built and installed for $KVER"
expect "module is not reported as deferred" \
    sh -c "! grep -q 'module build deferred' '$WORK/reinstall.log'"
expect "signing key was created" test -s "$CERT"
ko="$(find "/lib/modules/$KVER" -name 'anticheat.ko*' | head -1)"
expect "module file is installed" test -n "$ko"
expect "module is signed" test -n "$(modinfo -F signer "$ko")"

step "Reinstalling over an existing build"
src="/usr/src/anticheat-$VERSION/src/anticheat_module.c"
echo 'MODULE_INFO(smoke, "one");' >> "$src"
"$HELPER" install "$VERSION" --force
expect "--force rebuilds from changed source" \
    test "$(modinfo -F smoke "$ko")" = one
sed -i 's/smoke, "one"/smoke, "two"/' "$src"
mv "/lib/modules/$KVER/build" "/lib/modules/$KVER/build.off"
"$HELPER" install "$VERSION" --force | tee "$WORK/rebuild.log"
mv "/lib/modules/$KVER/build.off" "/lib/modules/$KVER/build"
expect "without headers, says the module was not rebuilt" \
    grep -q "module NOT rebuilt" "$WORK/rebuild.log"
expect "without headers, the old build is kept" \
    test "$(modinfo -F smoke "$ko")" = one
echo '#error smoke' >> "$src"
expect "a failed rebuild is an error" \
    sh -c "! '$HELPER' install '$VERSION' --force >/dev/null 2>&1"
expect "a failed rebuild leaves the installed module" \
    test "$(modinfo -F smoke "$ko")" = one
sed -i '/^#error smoke$/d' "$src"
"$HELPER" install "$VERSION" --force >/dev/null
expect "the next rebuild succeeds" test "$(modinfo -F smoke "$ko")" = two

step "Secure Boot enrollment"
check_mok

step "Removing"
"${DISTRO}_remove_pkgs"
expect "module is no longer registered" test -z "$(dkms status -m anticheat)"
# DKMS also reports nothing if the source is gone but the module is not.
expect "module file is gone" test ! -e "$ko"
for f in /usr/bin/anticheat "$HELPER" /usr/lib/hypranticheat-server/ac_server.py \
         /usr/lib/systemd/system/ac_server.service; do
    expect "$f is gone" test ! -e "$f"
done

printf '\nPASS: %s\n' "$DISTRO"
