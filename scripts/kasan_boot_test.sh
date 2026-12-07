#!/bin/bash
# kasan_boot_test.sh -- boots a KASAN + lockdep instrumented linux-6.12
# kernel in a VM (via virtme-ng), loads the real anticheat.ko into it,
# exercises the daemon CLI plus the real (non-safe-mode) ioctl fuzz
# harness against the real /dev/anticheat, and fails if the console/
# dmesg output shows a KASAN report, a lockdep splat, or any oops/
# warning/general-protection-fault during the run.
#
# This is the "real" run test/ioctl_fuzz.c's own header comment and
# README's "ioctl fuzzing" section describe as the one that actually
# closes the kernel-assurance gap: CI's per-push dry run only proves the
# harness itself is correct against the mock, which has none of a real
# kernel's copy_from_user()/access_ok() to stress.
#
# Needs: a Linux host, ideally with KVM available (falls back to much
# slower QEMU/TCG software emulation if not -- see
# .github/workflows/kasan-boot.yml, which runs this nightly rather than
# per-push for exactly that reason: GitHub-hosted runners don't reliably
# offer /dev/kvm), virtme-ng ("pipx install virtme-ng" -- recent distros
# mark the system Python as externally-managed, so plain `pip install`
# outside a venv typically fails), qemu-system-x86, and the usual kernel
# build deps (bc flex bison libelf-dev libssl-dev dwarves).
#
# Run locally: ./scripts/kasan_boot_test.sh
# Override the fuzz run via environment: IOCTL_FUZZ_ITERATIONS=2000
# IOCTL_FUZZ_SEED=$(date +%s) ./scripts/kasan_boot_test.sh -- the fixed
# defaults below keep a bare local invocation reproducible; the nightly
# workflow passes a fresh seed each run instead, so repeated nightly
# runs accumulate coverage rather than re-fuzzing the identical sequence
# forever.
#
# Boot noise vs module findings (#130): a kernel report that appears
# BEFORE the module is loaded (e.g. the sporadic KASAN wild-memory-access
# in swapper/0 during start_kernel under QEMU) cannot have been caused by
# the module, but it makes KASAN stop reporting (one report per boot
# unless kasan_multi_shot) and lockdep disable itself ("Disabling lock
# debugging due to kernel taint"), so a run that merely survived such a
# boot would test the module nearly blind. Such a boot is therefore
# DISCARDED and retried, up to KASAN_BOOT_ATTEMPTS boots (default 3); each
# discarded console log is kept as kasan-console.boot-noise-N.log. A
# finding at or after the module's first printk is always fatal at once.
# If every attempt has early noise the script exits 3 ("boot noise,
# module NOT tested"), distinct from a real finding (exit 1). A payload
# that never completes after the module loaded still fails at once; one
# that never got as far as loading the module, under early boot noise,
# is retried. Findings are classified by their kernel timestamp, so the
# final dmesg dump re-printing early lines is not mistaken for a module
# finding.
# KASAN_BOOT_CLASSIFY_ONLY=<console.log> classifies an existing log and
# exits (0 clean, 3 early boot noise only, 1 otherwise): no kernel build,
# no VM.
set -euo pipefail

cd "$(dirname "$0")/.." || exit 1
REPO_ROOT="$PWD"

IOCTL_FUZZ_ITERATIONS="${IOCTL_FUZZ_ITERATIONS:-300}"
IOCTL_FUZZ_SEED="${IOCTL_FUZZ_SEED:-20260819}"
if ! [[ "$IOCTL_FUZZ_ITERATIONS" =~ ^[1-9][0-9]*$ && "$IOCTL_FUZZ_SEED" =~ ^[0-9]+$ ]]; then
    echo "IOCTL_FUZZ_ITERATIONS must be a positive integer and IOCTL_FUZZ_SEED a non-negative integer (got ITERATIONS=$IOCTL_FUZZ_ITERATIONS SEED=$IOCTL_FUZZ_SEED)" >&2
    exit 2
fi
KASAN_BOOT_ATTEMPTS="${KASAN_BOOT_ATTEMPTS:-3}"
if ! [[ "$KASAN_BOOT_ATTEMPTS" =~ ^[1-9][0-9]*$ ]]; then
    echo "KASAN_BOOT_ATTEMPTS must be a positive integer (got $KASAN_BOOT_ATTEMPTS)" >&2
    exit 2
fi

KVER=6.12
WORKDIR="$(mktemp -d /tmp/ac_kasan_boot.XXXXXXXX)"
KDIR="$WORKDIR/linux-$KVER"
# Written directly here, not under $WORKDIR: the EXIT trap below deletes
# $WORKDIR on every exit path, including a mid-run cancellation (CI's
# timeout-minutes, or a local Ctrl-C) -- a log that only reached its
# final home via a post-vng `cp` would be lost in exactly the cases
# where the partial output matters most for diagnosis.
CONSOLE_LOG="$REPO_ROOT/kasan-console.log"

cleanup() {
    rm -rf "$WORKDIR"
}
trap cleanup EXIT

# What counts as a kernel-side finding.
FINDING_RE='BUG:|KASAN:|WARNING:|Call Trace:|INFO: possible circular locking dependency|INFO: suspicious RCU usage|general protection fault|Oops:'
# The module's first printk in dmesg/console format ("[  391.9] anticheat: ...").
# Everything stamped earlier than this line happened before the module existed.
MODULE_MARKER_RE='[]] anticheat: '

# classify_console LOG -- sets PAYLOAD_DONE, INSMOD_FAILED, MARKER_TS,
# EARLY_HITS (findings stamped before the module's first printk) and
# LATE_HITS (findings at/after it, or with no usable timestamp).
classify_console() {
    local log="$1" noload_early=0 out
    PAYLOAD_DONE=0
    INSMOD_FAILED=0
    grep -q "AC_KASAN_BOOT: payload complete" "$log" && PAYLOAD_DONE=1
    grep -q "AC_KASAN_BOOT: insmod failed" "$log" && INSMOD_FAILED=1
    # No module printk at all and no completion: the module never loaded,
    # so every timestamped finding predates it. (A completed payload with
    # no marker means the marker format changed: gate the whole log, as the
    # script always did.)
    if [ "$PAYLOAD_DONE" -eq 0 ] && [ "$INSMOD_FAILED" -eq 0 ]; then
        noload_early=1
    fi
    out=$(awk -v finding="$FINDING_RE" -v marker="$MODULE_MARKER_RE" \
              -v noload_early="$noload_early" '
        function ts(l,    t) {
            if (match(l, /^\[ *[0-9]+\.[0-9]+\]/)) {
                t = substr(l, RSTART + 1, RLENGTH - 2)
                gsub(/ /, "", t)
                return t + 0
            }
            return -1
        }
        { line[NR] = $0 }
        END {
            t0 = -1
            found = 0
            for (i = 1; i <= NR; i++)
                if (line[i] ~ marker) { t0 = ts(line[i]); found = 1; break }
            if (!found && noload_early + 0) t0 = 1e18
            for (i = 1; i <= NR; i++) {
                if (line[i] !~ finding) continue
                t = ts(line[i])
                if (t0 >= 0 && t >= 0 && t < t0)
                    print "EARLY:" i ":" line[i]
                else
                    print "LATE:" i ":" line[i]
            }
            print "MARKER:" (found ? t0 : "none")
        }' "$log")
    MARKER_TS=$(printf '%s\n' "$out" | sed -n 's/^MARKER://p')
    EARLY_HITS=$(printf '%s\n' "$out" | grep '^EARLY:' | head -5 || true)
    LATE_HITS=$(printf '%s\n' "$out" | grep '^LATE:' | head -5 || true)
}

# verdict -- one word for the classification above. Order matters: a real
# finding is fatal even if the same log also has boot noise; boot noise
# alone means "retry"; anything else without completion is a failure.
verdict() {
    if [ "$INSMOD_FAILED" -eq 1 ]; then
        echo FAIL_INSMOD
    elif [ -n "$LATE_HITS" ]; then
        echo FAIL_FINDING
    elif [ "$PAYLOAD_DONE" -eq 1 ]; then
        # Completed run: boot noise alone is retried, otherwise it passes.
        if [ -n "$EARLY_HITS" ]; then echo BOOT_NOISE; else echo PASS; fi
    elif [ -n "$EARLY_HITS" ] && [ "$MARKER_TS" = "none" ]; then
        # The boot died under noise before the module's first message: the
        # module never ran, so it cannot be implicated. Retry.
        echo BOOT_NOISE
    else
        # Payload never finished and the module had loaded (or no noise to
        # blame): a real failure, never retried away.
        echo FAIL_NOCOMPLETE
    fi
}

# Offline mode: classify an existing console log, no kernel build or VM.
if [ -n "${KASAN_BOOT_CLASSIFY_ONLY:-}" ]; then
    classify_console "$KASAN_BOOT_CLASSIFY_ONLY"
    echo "payload_done=$PAYLOAD_DONE insmod_failed=$INSMOD_FAILED marker_ts=$MARKER_TS"
    if [ -n "$EARLY_HITS" ]; then echo "early findings:"; printf '%s\n' "$EARLY_HITS"; fi
    if [ -n "$LATE_HITS" ]; then echo "late findings:"; printf '%s\n' "$LATE_HITS"; fi
    v=$(verdict)
    echo "verdict=$v"
    case "$v" in
    PASS) exit 0 ;;
    BOOT_NOISE) exit 3 ;;
    *) exit 1 ;;
    esac
fi

echo "== fetching linux-$KVER =="
# Download to a file with retries rather than piping straight into tar:
# a real HTTP/2 PROTOCOL_ERROR from cdn.kernel.org has been observed
# mid-transfer in practice, and curl's default retry logic doesn't cover
# it (only clear-cut connect/timeout failures). Piping a retried request
# into a live pipe is also a correctness risk on its own -- a retry
# re-emits the full file from byte 0, landing after whatever partial
# bytes the failed first attempt already wrote, corrupting the archive
# instead of just failing loudly.
curl -fsSL --retry 5 --retry-delay 3 --retry-all-errors \
    -o "$WORKDIR/linux-$KVER.tar.xz" \
    "https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-$KVER.tar.xz"
curl -fsSL -o "$WORKDIR/sha256sums.asc" \
    "https://cdn.kernel.org/pub/linux/kernel/v6.x/sha256sums.asc"
grep "linux-$KVER.tar.xz" "$WORKDIR/sha256sums.asc" | (cd "$WORKDIR" && sha256sum -c -)
tar -xJf "$WORKDIR/linux-$KVER.tar.xz" -C "$WORKDIR"

# Pick the compiler for the test kernel. linux-6.12.0 predates GCC 15 and does
# not build with it: GCC 15 defaults to -std=gnu23 (the x86 EFI stub and boot
# code rebuild their own flags without -std=gnu11, so `bool`/`false` become
# keywords and stddef.h/types.h fail) and adds
# -Wunterminated-string-initialization (the ACPI table signatures trip it
# under CONFIG_WERROR). Those need per-directory flag patches in the kernel;
# an older GCC avoids the whole class. An explicit CC=... wins; otherwise use
# the default gcc unless it is 15+, in which case fall back to gcc-14/13/12.
gcc_major() {
    "$1" -dumpversion 2>/dev/null | cut -d. -f1
}
KCC="${CC:-}"
if [ -z "$KCC" ]; then
    KCC=gcc
    if [ "$(gcc_major gcc)" -ge 15 ] 2>/dev/null; then
        KCC=""
        for cand in gcc-14 gcc-13 gcc-12; do
            if command -v "$cand" >/dev/null 2>&1; then
                KCC="$cand"
                break
            fi
        done
        if [ -z "$KCC" ]; then
            echo "FATAL: default gcc is $(gcc -dumpversion), too new for linux-$KVER; install gcc-14 (or gcc-13/12), or set CC=" >&2
            exit 1
        fi
    fi
fi
echo "== kernel compiler: $KCC ($("$KCC" --version | head -1)) =="
# HOSTCC too: the kernel's own host tools break under a C23 default as well.
kmake() {
    make -C "$KDIR" ARCH=x86_64 CC="$KCC" HOSTCC="$KCC" "$@"
}

echo "== configuring: defconfig + KASAN/lockdep debug fragment =="
kmake defconfig

# Generic KASAN (not SW/HW tags -- this targets a plain x86_64 QEMU
# guest, no MTE/tag-capable hardware involved) + full lockdep validation.
# CONFIG_FRAME_WARN=0 because KASAN's redzones legitimately inflate stack
# frame sizes past the default warning threshold; that's expected
# instrumentation overhead, not a bug in this module's own code.
#
# scripts/config, not scripts/kconfig/merge_config.sh: the same tool
# ci.yml's own module job already uses (for MODULE_SIG/MODULE_SIG_SHA256)
# and has a real, verified-working track record in this exact CI
# environment. merge_config.sh's own internal `make ... alldefconfig`
# step failed here ("No rule to make target 'alldefconfig'") on a real
# run -- not worth chasing when there's already a proven alternative.
"$KDIR/scripts/config" --file "$KDIR/.config" \
    --enable KASAN \
    --enable KASAN_GENERIC \
    --enable KASAN_INLINE \
    --enable LOCKDEP \
    --enable PROVE_LOCKING \
    --enable DEBUG_ATOMIC_SLEEP \
    --set-val FRAME_WARN 0
kmake olddefconfig

# scripts/config --enable doesn't fail the build if a requested symbol
# silently didn't stick (e.g. a missing dependency) -- verify explicitly
# rather than discovering a plain, uninstrumented boot later via absence
# of any KASAN output at all.
for sym in CONFIG_KASAN CONFIG_KASAN_GENERIC CONFIG_LOCKDEP CONFIG_PROVE_LOCKING; do
    grep -qx "${sym}=y" "$KDIR/.config" || {
        echo "FATAL: $sym did not stick after olddefconfig -- see $KDIR/.config" >&2
        exit 1
    }
done

echo "== building the kernel (full build, not modules_prepare -- this is slow) =="
kmake -j"$(nproc)" all

echo "== building anticheat.ko against this tree =="
make -C "$REPO_ROOT" KDIR="$KDIR" CC="$KCC" module
test -s "$REPO_ROOT/anticheat.ko"

echo "== building userspace (daemon + ioctl_fuzz) =="
make -C "$REPO_ROOT" CFLAGS="-O2 -Wall -Wextra -Werror" daemon ioctl-fuzz

echo "== writing in-VM payload =="
PAYLOAD="$WORKDIR/in_vm_payload.sh"
cat > "$PAYLOAD" <<PAYLOAD_EOF
#!/bin/bash
# Runs as root inside the guest, against the host filesystem virtme-ng
# shares in -- \$REPO_ROOT below is the real repo path, not a copy.
#
# -x only, deliberately not -e: this module's own CLI legitimately
# returns nonzero for informational-not-broken outcomes (ENODEV when
# kprobe-based syscall-table discovery doesn't land one, a nonzero
# hidden-module/hook count when the detector fires, etc.) -- confirmed
# against real runs, where treating those as fatal aborted the payload
# before the real ioctl fuzz run or the dmesg dump ever executed. That
# matches this script's own stated pass/fail philosophy below: the
# dmesg grep is the gate, not any individual command's exit code (same
# reasoning ioctl_fuzz.c's own header comment already gives for why its
# exit code isn't the fuzz-harness gate either). Only insmod/rmmod get
# an explicit fatal check -- those failing means the payload itself is
# broken, not that the module reported something.
set -x
cd "$REPO_ROOT" || exit 1

insmod ./anticheat.ko ac_verbose=1 || { echo "AC_KASAN_BOOT: insmod failed"; exit 1; }
sleep 0.3

./anticheat status
echo "AC_KASAN_BOOT: status exited \$?"

# Same smoke sequence diag.sh already uses interactively: protect a
# throwaway child, exercise the read paths, unprotect, before moving on
# to the actual fuzz stress below.
sleep 300 &
V=\$!
./anticheat protect --pid "\$V"
echo "AC_KASAN_BOOT: protect exited \$?"
sleep 0.3
./anticheat list
echo "AC_KASAN_BOOT: list exited \$?"
./anticheat events
echo "AC_KASAN_BOOT: events exited \$?"
./anticheat syscalls
echo "AC_KASAN_BOOT: syscalls exited \$?"
./anticheat scan --pid \$\$
echo "AC_KASAN_BOOT: scan exited \$?"
./anticheat modules
echo "AC_KASAN_BOOT: modules exited \$?"
./anticheat vmcheck
echo "AC_KASAN_BOOT: vmcheck exited \$?"
./anticheat unprotect --pid "\$V"
echo "AC_KASAN_BOOT: unprotect exited \$?"
kill "\$V" 2>/dev/null

echo "AC_KASAN_BOOT: running the real ioctl fuzz harness (full pointer-corruption fuzzing, no safe-pointers-only)"
./test/ioctl_fuzz $IOCTL_FUZZ_ITERATIONS $IOCTL_FUZZ_SEED
echo "AC_KASAN_BOOT: ioctl_fuzz exited \$? (informational -- see its own header comment on why this isn't the pass/fail gate)"

rmmod anticheat || { echo "AC_KASAN_BOOT: rmmod failed"; exit 1; }

# vng's --exec channel only carries this script's own stdout/stderr, not
# the guest kernel's printk/dmesg ring buffer -- confirmed against a real
# run, where the captured console log contained this script's own trace
# and nothing else, meaning the BUG:/KASAN:/lockdep grep below was
# silently checking an empty haystack. Dump the ring buffer explicitly so
# it actually reaches $CONSOLE_LOG via the host-side tee.
echo "AC_KASAN_BOOT: dumping kernel ring buffer"
dmesg

echo "AC_KASAN_BOOT: payload complete"
PAYLOAD_EOF
chmod +x "$PAYLOAD"

# --memory bumped from vng's own default: KASAN's shadow memory roughly
# doubles effective memory pressure, and a too-small guest failing to
# boot at all would otherwise look identical to a genuine hang.
#
# `|| true`: vng's own exit code isn't the pass/fail signal here (same
# reasoning as the ioctl_fuzz harness's own exit code below) -- under
# `set -e`/pipefail a nonzero here would abort the script immediately,
# before the real grep-based checks below ever run. tee already writes
# $CONSOLE_LOG directly at its final ($REPO_ROOT) location as output
# arrives, so a cancellation partway through still leaves a real partial
# log on disk -- see the CONSOLE_LOG assignment above for why that's not
# just under $WORKDIR. Each attempt starts a fresh $CONSOLE_LOG (tee
# truncates), so an early finding from a discarded boot cannot
# contaminate the next one; the discarded log is saved first.
attempt=1
discarded=0
while :; do
    echo "== booting via virtme-ng (attempt $attempt of $KASAN_BOOT_ATTEMPTS) =="
    vng --run "$KDIR" --memory 3072M --exec "$PAYLOAD" 2>&1 | tee "$CONSOLE_LOG" || true

    echo "== checking captured console output for KASAN/lockdep/oops findings =="
    # Pass/fail is this classification, not the ioctl_fuzz harness's own
    # exit code -- consistent with that harness's own header comment: its
    # exit code only reflects whether *userspace* survived, not the kernel.
    classify_console "$CONSOLE_LOG"
    case "$(verdict)" in
    BOOT_NOISE)
        echo "== kernel report(s) BEFORE the module loaded (not attributable to it): ==" >&2
        printf '%s\n' "$EARLY_HITS" >&2
        if [ "$attempt" -lt "$KASAN_BOOT_ATTEMPTS" ]; then
            cp "$CONSOLE_LOG" "$REPO_ROOT/kasan-console.boot-noise-$attempt.log"
            echo "== discarding boot $attempt (saved as kasan-console.boot-noise-$attempt.log): a kernel report before the module loads turns KASAN reporting off and disables lockdep, so this run would test the module nearly blind. Retrying. ==" >&2
            echo "::warning title=KASAN boot noise::discarded boot $attempt of $KASAN_BOOT_ATTEMPTS (kernel report before the module loaded); see kasan-console.boot-noise-$attempt.log"
            attempt=$((attempt + 1))
            discarded=$((discarded + 1))
            continue
        fi
        echo "FAIL: boot noise before the module loaded persisted across $attempt attempt(s); the module was NOT tested under a clean KASAN+lockdep state. See $CONSOLE_LOG and kasan-console.boot-noise-*.log." >&2
        exit 3
        ;;
    FAIL_INSMOD)
        echo "FAIL: insmod failed inside the guest -- the module did not load. See $CONSOLE_LOG." >&2
        exit 1
        ;;
    FAIL_FINDING)
        echo "FAIL: kernel-side finding detected in the console log above (at or after the module's first message)." >&2
        printf '%s\n' "$LATE_HITS" >&2
        exit 1
        ;;
    FAIL_NOCOMPLETE)
        echo "FAIL: payload never reported completion -- boot, insmod, or the in-VM script likely crashed/hung before finishing. See $CONSOLE_LOG." >&2
        exit 1
        ;;
    PASS)
        break
        ;;
    esac
done

if [ "$discarded" -gt 0 ]; then
    echo "NOTE: $discarded boot(s) discarded for pre-module boot noise (kasan-console.boot-noise-*.log); the passing run above had none."
fi
echo "PASS: kernel survived the real ioctl fuzz harness + CLI exercise under KASAN+lockdep with no findings"
