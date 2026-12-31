#!/bin/sh
# dkms-helper.sh -- the DKMS-install and Secure Boot enrollment steps that
# every way of installing the kernel module shares: scripts/dkms-install.sh
# and the Debian, Fedora and AUR hypranticheat-dkms packages (which install
# this file as /usr/lib/hypranticheat/dkms-helper.sh). Keep the logic here
# rather than in the individual maintainer scripts.
#
# Usage (as root):
#   dkms-helper.sh install VERSION [--force]
#       Build and install the already-registered module (`dkms add` first) for
#       the running kernel. --force rebuilds one that is already built, as
#       its source may have changed (without headers, the old build is kept).
#       Succeeds without building if the running kernel's headers are not
#       installed: DKMS builds it later (AUTOINSTALL, see dkms.conf).
#   dkms-helper.sh enroll-mok [--no-prompt]
#       If Secure Boot is on and the signing key is not trusted yet, enroll
#       it. Only prints the command to run when there is no terminal, or
#       with --no-prompt. Safe to re-run at any time, e.g. after a deferred
#       build has finally created the key.
#
# POSIX sh: Debian runs maintainer scripts with dash.
set -eu

NAME=anticheat
CERT=/var/lib/anticheat/mok/mok.der

say() { printf '==> %s\n' "$@"; }

# How to tell the user to re-run the enrollment: the path they ran or that
# their package installed.
SELF="$(readlink -f "$0")"

# The same test DKMS itself makes before a build. DKMS's exit status can't
# be used for this: "headers not found" is 21 only since DKMS 3.1.5. Before
# that (Ubuntu 24.04 ships 3.0.11) it is 1, the same as many
# unrelated failures.
have_headers() {
    [ -e "/lib/modules/$(uname -r)/build/include" ]
}

is_registered() {
    [ -n "$(dkms status -m "$NAME" -v "$1" 2>/dev/null)" ]
}

# Already built for the running kernel, so installing it needs no headers.
is_built() {
    dkms status -m "$NAME" -v "$1" -k "$(uname -r)" 2>/dev/null |
        grep -qE ': (built|installed)'
}

cmd_install() {
    ver="$1"
    # Nothing else is passed on: with e.g. -k, the check for the running
    # kernel's headers below would look at the wrong kernel.
    case "${2-}" in
        ""|--force) ;;
        *) usage ;;
    esac
    [ "$#" -le 2 ] || usage
    rc=0
    stale=
    # `dkms install --force` alone installs the existing build again. Rebuild
    # over it rather than removing it first: if that fails, the installed
    # module stays in place. Not only if is_built: a failed rebuild clears
    # that, and `dkms install` then refuses because of the installed module.
    if [ -n "${2-}" ]; then
        if have_headers; then
            dkms build -m "$NAME" -v "$ver" --force || rc=$?
        elif is_built "$ver"; then
            stale=1
        fi
    fi
    if [ "$rc" -eq 0 ]; then
        dkms install -m "$NAME" -v "$ver" ${2:+"$2"} || rc=$?
    fi
    if [ "$rc" -eq 0 ] && [ -n "$stale" ]; then
        say "module NOT rebuilt: no headers installed for kernel $(uname -r)." \
            "The existing build was kept. Install the headers, then run:" \
            "sudo $SELF install $ver --force"
        return 0
    fi
    if [ "$rc" -eq 0 ]; then
        say "module installed. Load it with: sudo modprobe $NAME" \
            "(if an older build is loaded, unload that first: sudo rmmod $NAME)"
        return 0
    fi

    # An unregistered module is never built later, so that is a failure
    # whether or not there are headers. If the module is already built, the
    # missing headers are not what went wrong.
    if ! have_headers && is_registered "$ver" && ! is_built "$ver"; then
        say "module build deferred: no headers installed for kernel $(uname -r)." \
            "DKMS will build it automatically once a kernel and its headers" \
            "are installed; check with: sudo dkms status -m $NAME" \
            "If Secure Boot is on, the signing key also only exists after that" \
            "build. Enroll it then with: sudo $SELF enroll-mok"
        return 0
    fi

    say "dkms install FAILED (exit $rc). See the output above, and" \
        "/var/lib/dkms/$NAME/$ver/build/make.log (or .../log/make.log)." >&2
    return "$rc"
}

cmd_enroll_mok() {
    prompt=1
    case "${1-}" in
        "") ;;
        --no-prompt) prompt=0 ;;
        *) usage ;;
    esac

    # No key yet: nothing has been built (see the deferred case above).
    [ -e "$CERT" ] || return 0
    if ! command -v mokutil >/dev/null 2>&1; then
        say "mokutil not found. If Secure Boot is on, install it and run:" \
            "  sudo mokutil --import $CERT"
        return 0
    fi
    # Secure Boot off, or no UEFI at all.
    mokutil --sb-state 2>/dev/null | grep -qi enabled || return 0
    if mokutil --test-key "$CERT" 2>/dev/null | grep -qi "already enrolled"; then
        return 0
    fi

    say "Secure Boot is ON and the module's signing key is not trusted yet." \
        "Until it is, the module will fail to load."
    # `mokutil --import` asks for a one-time password and has no
    # non-interactive mode, so never start it where it can't be answered.
    if [ "$prompt" -eq 0 ] || [ ! -t 0 ] || [ ! -t 1 ]; then
        say "Enroll it from a terminal:" \
            "  sudo mokutil --import $CERT"
    else
        say "Enrolling it now; you will be asked to set a one-time password."
        if ! mokutil --import "$CERT"; then
            say "mokutil --import failed. Enroll it manually:" \
                "  sudo mokutil --import $CERT" >&2
            return 1
        fi
    fi
    # UEFI deliberately needs someone at the console to trust a new key, so
    # nothing can automate past this point.
    say "Then REBOOT and approve it in the blue 'MOK Management' screen" \
        "(Enroll MOK -> Continue -> enter the password -> Reboot)."
}

usage() {
    echo "usage: $0 install VERSION [--force] | enroll-mok [--no-prompt]" >&2
    exit 2
}

[ "$#" -ge 1 ] || usage
cmd="$1"
shift
case "$cmd" in
    install) [ "$#" -ge 1 ] || usage; cmd_install "$@" ;;
    enroll-mok) cmd_enroll_mok "$@" ;;
    *) usage ;;
esac
