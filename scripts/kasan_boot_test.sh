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
set -euo pipefail

cd "$(dirname "$0")/.." || exit 1
REPO_ROOT="$PWD"

IOCTL_FUZZ_ITERATIONS="${IOCTL_FUZZ_ITERATIONS:-300}"
IOCTL_FUZZ_SEED="${IOCTL_FUZZ_SEED:-20260819}"
if ! [[ "$IOCTL_FUZZ_ITERATIONS" =~ ^[1-9][0-9]*$ && "$IOCTL_FUZZ_SEED" =~ ^[0-9]+$ ]]; then
    echo "IOCTL_FUZZ_ITERATIONS must be a positive integer and IOCTL_FUZZ_SEED a non-negative integer (got ITERATIONS=$IOCTL_FUZZ_ITERATIONS SEED=$IOCTL_FUZZ_SEED)" >&2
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

echo "== fetching linux-$KVER =="
./scripts/fetch-kernel-source.sh "$KVER" "$WORKDIR"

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
# Shared by the host-side checks below and the in-VM pre-insmod bail-out
# (expanded into the payload heredoc): the guest must recognize exactly the
# same set of findings as the host.
FINDINGS_RE='BUG:|KASAN:|WARNING:|Call Trace:|INFO: possible circular locking dependency|INFO: suspicious RCU usage|general protection fault|Oops:'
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

# Dump the ring buffer before the marker too, not just after rmmod: an
# early-boot finding (raised before this payload even ran) is only in the
# ring buffer, never in this script's own stdout, so the host-side retry
# check -- which inspects the log prefix up to the pre-insmod marker --
# could not see it otherwise. The post-module dump further down still
# covers everything the module itself printed.
dmesg
# If that dump already shows a finding, stop before loading the module:
# the kernel taints itself and disables further KASAN/lockdep reports
# after the first one, so module exercise would be blind anyway -- and a
# post-load finding from this attempt would be silently lost when the
# host retries and the next attempt's tee overwrites this log. The host
# retries based on the early finding in the prefix above the marker.
#
# Tracing off around just this check: with set -x, the trace of the grep
# below prints the expanded regex itself (including "BUG:"/"KASAN:") to
# stderr before the marker, which the host's prefix check would then match
# even on a clean boot -- forcing a retry/failure every time. The grep's
# own output (real findings) is stdout and stays visible either way.
set +x
if dmesg | grep -E "$FINDINGS_RE"; then
    echo "AC_KASAN_BOOT: early-boot finding; skipping module exercise"
    echo "AC_KASAN_BOOT: pre-insmod"
    exit 0
fi
set -x
echo "AC_KASAN_BOOT: pre-insmod"
insmod ./anticheat.ko ac_verbose=1 || { echo "AC_KASAN_BOOT: insmod failed"; exit 1; }
sleep 0.3

# The module must report no lost defense on this kernel: its load-time
# self-test passed, and it said so without [DEGRADED]. Tracing off, so the
# trace can't print text that the host-side checks look for.
set +x
load_log=\$(dmesg | grep "anticheat: ")
if printf '%s\n' "\$load_log" | grep -q "anticheat: self-test passed" &&
    printf '%s\n' "\$load_log" | grep "anticheat: loaded (" | grep -qv "DEGRADED"; then
    echo "AC_KASAN_BOOT: load self-test ok"
else
    printf '%s\n' "\$load_log" | grep -E "DEGRADED|not located|self-test|loaded \("
    echo "AC_KASAN_BOOT: load self-test FAIL"
fi
# During init the module isn't live yet, so the self-test can't see itself
# in the module walk. Now it can: an empty list would hide every module.
if ./anticheat modules | grep -qE "^ *anticheat +size="; then
    echo "AC_KASAN_BOOT: module walk ok"
else
    echo "AC_KASAN_BOOT: module walk FAIL"
fi
set -x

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

# Real-kernel unit assertion for SCAN_BEGIN.starttime. The mock can prove
# its own field-22 parsing but cannot catch a wrong field or unit in the
# kernel conversion; compare the daemon value with an independent read of
# /proc/<pid>/stat field 22 for the SAME live pid. comm may contain spaces
# and ')'; strip through the LAST ')'. Field 3 (state) is then \$1;
# field 22 (starttime) is \$20. Field 22 is USER_HZ ticks since boot,
# matching /proc readers in the init time namespace.
scan_starttime_output=\$(./anticheat scan --pid \$\$ 2>&1)
scan_starttime_rc=\$?
printf '%s\n' "\$scan_starttime_output"
echo "AC_KASAN_BOOT: scan exited \$scan_starttime_rc"
scan_starttime=\$(printf '%s\n' "\$scan_starttime_output" |
    sed -n 's/^start-time: \([0-9][0-9]*\)$/\1/p' | head -n 1)
proc_starttime_stat=\$(cat /proc/\$\$/stat)
proc_starttime_rest=\${proc_starttime_stat##*) }
set -- \$proc_starttime_rest
proc_starttime=\${20}
if [ -n "\$scan_starttime" ] && [ "\$scan_starttime" = "\$proc_starttime" ]; then
    echo "AC_KASAN_BOOT: starttime MATCH"
else
    echo "AC_KASAN_BOOT: starttime MISMATCH"
    echo "scan_starttime=\$scan_starttime proc_starttime=\$proc_starttime"
fi

# Real-module exercise for scans that start at SCAN_BEGIN. These use the
# real discovery-time starttime returned for this pid; nonzero command
# status is informational unless a separate check above rejects it.
./anticheat scan --pid \$\$ --hash
echo "AC_KASAN_BOOT: scan --hash exited \$?"
./anticheat scan --pid \$\$ --check-implicit-layers
echo "AC_KASAN_BOOT: scan --check-implicit-layers exited \$?"

# #34 split-mode: this VM runs the payload as real root, so the
# sandboxed worker must really start here.  AC_PRIVSEP=required forbids
# the monolithic fallback: if the probe cannot succeed, the scan is
# inconclusive and the marker below fails host-side.  A known probe
# manifest is installed in a scanned system directory and its exact
# layer line is required in the scan output, so a guest with no
# manifests (which would print "none active" without any worker call)
# cannot pass; the mode is grepped from this same scan's own output,
# not from a separate status process.
# The guest root filesystem is read-only (writing the manifest
# straight into /etc fails EROFS), so mount a throwaway tmpfs on a
# directory that always exists in the guest (/usr/local/share, which
# the scanner reads) and create the scanned subdirectory inside it.
# Every fixture step's status is checked: a setup failure prints the
# distinct fixture marker below so the host reports a fixture
# problem, not a worker failure.
privsep_fixture_ok=1
privsep_mount_ok=0
privsep_scan_output=
privsep_scan_rc=1
if mount -t tmpfs tmpfs /usr/local/share 2>/dev/null; then
    privsep_mount_ok=1
else
    privsep_fixture_ok=0
fi
if [ "\$privsep_mount_ok" -eq 1 ] && ! mkdir -p /usr/local/share/vulkan/implicit_layer.d 2>/dev/null; then
    privsep_fixture_ok=0
fi
if [ "\$privsep_fixture_ok" -eq 1 ] && ! printf '%s\n' '{"layer":{"name":"VK_LAYER_AC_KASAN_PROBE","library_path":"/tmp/ac_kasan_probe.so"}}' > /usr/local/share/vulkan/implicit_layer.d/ac-kasan-probe.json; then
    privsep_fixture_ok=0
fi
if [ "\$privsep_fixture_ok" -eq 1 ]; then
    privsep_scan_output=\$(AC_VKLAYER_SPLIT=1 AC_PRIVSEP=required ./anticheat scan --pid \$\$ --check-implicit-layers 2>&1)
    privsep_scan_rc=\$?
    rm -f /usr/local/share/vulkan/implicit_layer.d/ac-kasan-probe.json
fi
if [ "\$privsep_mount_ok" -eq 1 ]; then
    umount /usr/local/share 2>/dev/null
fi
printf '%s\n' "\$privsep_scan_output"
echo "AC_KASAN_BOOT: split scan --check-implicit-layers exited \$privsep_scan_rc"
if [ "\$privsep_fixture_ok" -ne 1 ]; then
    echo "AC_KASAN_BOOT: privsep fixture setup FAIL"
elif [ "\$privsep_scan_rc" -eq 0 ] && ! printf '%s' "\$privsep_scan_output" | grep -q "inconclusive" && printf '%s' "\$privsep_scan_output" | grep -q "VK_LAYER_AC_KASAN_PROBE -> /tmp/ac_kasan_probe.so" && printf '%s' "\$privsep_scan_output" | grep -q "Implicit Vulkan-layer check (privsep: split)"; then
    echo "AC_KASAN_BOOT: privsep worker ok"
else
    echo "AC_KASAN_BOOT: privsep worker FAIL"
fi
# #34 slice 2 periodic split: run the real daemon briefly at a 1 s
# implicit-layer interval with AC_PRIVSEP=required (no monolithic
# fallback may invent the result).  The first pass sees an empty
# scanned directory (baseline 0 for the already-protected sleep pid);
# an unknown fixture layer then appears and a later pass must warn
# on the baseline growth -- proof the periodic path itself parsed
# via the batch worker, not only the one-shot scan above.  The log
# lives in /var/tmp (/tmp itself is read-only in the guest, which
# silently ate the daemon's redirect on the first KASAN run) and
# the daemon runs --foreground: daemonized, it would redirect
# stderr to /var/log/anticheat.log and the captured background pid
# would be a short-lived parent, so neither the grep nor the kill
# below would mean anything.  (No literal dollar-bang in comments
# here: this payload heredoc is unquoted, so the host shell would
# expand it at generation time.)
#
# Mask every scanned manifest directory (the system ones plus the
# root home's per-user dirs, since the daemon and sleep run as root)
# with a throwaway tmpfs, rather than only /usr/local/share: a
# pre-existing guest manifest with a long name could otherwise fill the
# bounded warning name list and hide the fixture name even though the
# worker parsed it correctly.  Nonexistent directories are skipped
# because the scanner skips them.
periodic_fixture_ok=1
periodic_mounts=
periodic_log=/var/tmp/ac-periodic.log
for d in /etc/vulkan/implicit_layer.d /usr/local/etc/vulkan/implicit_layer.d /usr/share/vulkan/implicit_layer.d /usr/local/share /root/.config/vulkan/implicit_layer.d /root/.local/share/vulkan/implicit_layer.d; do
    if [ -d "\$d" ]; then
        if mount -t tmpfs tmpfs "\$d" 2>/dev/null; then
            periodic_mounts="\$periodic_mounts \$d"
        else
            periodic_fixture_ok=0
        fi
    fi
done
if [ "\$periodic_fixture_ok" -eq 1 ] && ! mkdir -p /usr/local/share/vulkan/implicit_layer.d 2>/dev/null; then
    periodic_fixture_ok=0
fi
: > "\$periodic_log" 2>/dev/null || periodic_fixture_ok=0
if [ "\$periodic_fixture_ok" -eq 1 ]; then
    AC_IMPLICIT_LAYER_CHECK_INTERVAL=1 AC_PRIVSEP=required ./anticheat start --foreground >"\$periodic_log" 2>&1 &
    periodic_pid=\$!
    # One predicate for the whole proof: a single log line must name the
    # protected sleep pid (\$V), the growth warning, and the fixture
    # layer, and carry the daemon's positive evidence that this pass's
    # parse went through the privsep Vulkan worker batch exchange (the
    # suffix is emitted only when a real exchange completed, so a
    # regression routing the periodic warning through monolithic parsing
    # cannot satisfy it).  The daemon is itself protected and warns
    # about its own pid too, so an "any warning line" grep could pass on
    # the wrong process without the periodic path ever observing the
    # fixture.
    periodic_warned() {
        grep -qE "^pid \${V} \(sleep\): [0-9]+ unrecognized implicit Vulkan layer\(s\) active \(.*VK_LAYER_AC_KASAN_PERIODIC_UNKNOWN.*\(parsed by privsep Vulkan worker batch exchange\)$" "\$periodic_log" &&
            ! grep -q "falling back to monolithic" "\$periodic_log"
    }
    if ! printf '%s\n' '{"layer":{"name":"VK_LAYER_AC_KASAN_PERIODIC_UNKNOWN","library_path":"/tmp/ac_kasan_periodic.so"}}' > /usr/local/share/vulkan/implicit_layer.d/ac-kasan-periodic.json; then
        periodic_fixture_ok=0
    fi
    # Bounded wait for the actual expected signal instead of fixed
    # sleeps: a sleep long enough for a fast host is either too short
    # on slow TCG (false FAIL) or wasted time.  The first pass records
    # the empty directory as the baseline; if it happens to run only
    # after the fixture is written, the fixture becomes the baseline
    # silently and no warning would ever come.  So after the first
    # bound, add a SECOND unknown layer: by then many passes must have
    # run (interval is 1 s), so the baseline is 1 and 2 > 1 must warn
    # on the next pass.  Only a first pass later than the whole bound
    # would still miss it -- pathological, and reported as FAIL.
    periodic_died_early=0
    periodic_waited=0
    while [ "\$periodic_waited" -lt 30 ] && ! periodic_warned; do
        if ! kill -0 \$periodic_pid 2>/dev/null; then
            periodic_died_early=1
            break
        fi
        sleep 1
        periodic_waited=\$((periodic_waited + 1))
    done
    if ! periodic_warned && [ "\$periodic_died_early" -eq 0 ]; then
        if ! printf '%s\n' '{"layer":{"name":"VK_LAYER_AC_KASAN_PERIODIC_SECOND","library_path":"/tmp/ac_kasan_periodic2.so"}}' > /usr/local/share/vulkan/implicit_layer.d/ac-kasan-periodic2.json; then
            periodic_fixture_ok=0
        fi
        periodic_waited=0
        while [ "\$periodic_waited" -lt 60 ] && ! periodic_warned; do
            if ! kill -0 \$periodic_pid 2>/dev/null; then
                periodic_died_early=1
                break
            fi
            sleep 1
            periodic_waited=\$((periodic_waited + 1))
        done
    fi
    if kill -0 \$periodic_pid 2>/dev/null; then
        if ! kill -TERM \$periodic_pid 2>/dev/null; then
            periodic_died_early=1
        fi
        periodic_shutdown_waited=0
        while kill -0 \$periodic_pid 2>/dev/null && [ "\$periodic_shutdown_waited" -lt 10 ]; do
            sleep 1
            periodic_shutdown_waited=\$((periodic_shutdown_waited + 1))
        done
        if kill -0 \$periodic_pid 2>/dev/null; then
            kill -KILL \$periodic_pid 2>/dev/null || true
            periodic_died_early=1
            periodic_kill_waited=0
            while kill -0 \$periodic_pid 2>/dev/null && [ "\$periodic_kill_waited" -lt 10 ]; do
                sleep 1
                periodic_kill_waited=\$((periodic_kill_waited + 1))
            done
            if kill -0 \$periodic_pid 2>/dev/null; then
                echo "AC_KASAN_BOOT: privsep periodic FAIL (daemon survived SIGKILL; shutdown failed)"
                exit 1
            fi
        fi
    else
        periodic_died_early=1
    fi
    wait \$periodic_pid 2>/dev/null
    periodic_rc=\$?
fi
for d in \$periodic_mounts; do
    umount "\$d" 2>/dev/null
done
cat "\$periodic_log"
if [ "\$periodic_fixture_ok" -ne 1 ]; then
    echo "AC_KASAN_BOOT: privsep periodic fixture setup FAIL"
elif [ "\${periodic_died_early:-0}" -eq 1 ]; then
    echo "AC_KASAN_BOOT: privsep periodic FAIL (daemon exited early, rc=\${periodic_rc:-1})"
elif [ "\${periodic_rc:-1}" -ne 0 ]; then
    echo "AC_KASAN_BOOT: privsep periodic FAIL (daemon exit rc=\${periodic_rc:-1})"
elif periodic_warned; then
    echo "AC_KASAN_BOOT: privsep periodic ok"
else
    echo "AC_KASAN_BOOT: privsep periodic FAIL"
fi
./anticheat scan --pid \$\$ --check-preload
echo "AC_KASAN_BOOT: scan --check-preload exited \$?"
./anticheat scan --pid \$\$ --check-vklayers
echo "AC_KASAN_BOOT: scan --check-vklayers exited \$?"
./anticheat scan --pid \$\$ --check-hooks
echo "AC_KASAN_BOOT: scan --check-hooks exited \$?"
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

echo "== booting via virtme-ng =="
# --memory bumped from vng's own default: KASAN's shadow memory roughly
# doubles effective memory pressure, and a too-small guest failing to
# boot at all would otherwise look identical to a genuine hang.
#
# no5lvl: on a runner whose CPU has 5-level paging (la57), this kernel can
# report a KASAN wild-memory-access in do_raw_spin_lock before the module is
# loaded, on every attempt. identify_cpu() clears the CPU's feature bits for a
# moment, KASAN's shadow bounds depend on the la57 bit until alternatives are
# patched, and an interrupt at that moment finds valid addresses out of bounds.
#
# vng's ordinary nonzero exit code isn't the pass/fail signal here (same
# reasoning as the ioctl_fuzz harness's own exit code below); `set +e`
# lets the real checks below inspect partial output instead of aborting
# immediately. `timeout` bounds each boot attempt (KASAN_BOOT_TIMEOUT,
# default 25m); `timeout -k 60` escalates to SIGKILL 60s after SIGTERM.
# A boot with no guest output after KASAN_BOOT_START_TIMEOUT seconds (default
# 720) is stopped and retried as a runner/QEMU startup hang; after guest
# output it is not retried as infrastructure; existing finding/completion
# checks still apply. Without KVM a good boot needs up to 8 minutes for its
# first output. Waiting the full 25 minutes for a hung one would use up
# ci.yml's 60-minute job limit before the third attempt.
# tee already writes $CONSOLE_LOG directly at its final ($REPO_ROOT)
# location as output arrives, so a cancellation partway through still
# leaves a real partial log on disk -- see the CONSOLE_LOG assignment
# above for why that's not just under $WORKDIR.
MAX_BOOT_ATTEMPTS=${KASAN_BOOT_ATTEMPTS:-3}
BOOT_START_TIMEOUT=${KASAN_BOOT_START_TIMEOUT:-720}
# The payload's own trace or markers, or a kernel log line. The guest boots
# with "quiet", so the payload's trace is normally the first of them.
GUEST_OUTPUT_RE='^(\+ |AC_KASAN_BOOT:|\[ *[0-9]+\.[0-9]+\])'
BOOT_PID_FILE="$WORKDIR/boot.pid"
BOOT_HUNG_FILE="$WORKDIR/boot.hung"

# Stops the boot whose pid is in $BOOT_PID_FILE if the guest printed nothing
# in time. `timeout` passes the SIGTERM on and still escalates to SIGKILL.
watch_boot_start() {
    local deadline=$((SECONDS + BOOT_START_TIMEOUT))
    while [ "$SECONDS" -lt "$deadline" ]; do
        sleep 2
        if grep -qE "$GUEST_OUTPUT_RE" "$CONSOLE_LOG"; then
            return 0
        fi
    done
    touch "$BOOT_HUNG_FILE"
    kill -TERM "$(cat "$BOOT_PID_FILE")"
}

attempt=1
while :; do
    echo "== boot attempt $attempt/$MAX_BOOT_ATTEMPTS =="
    rm -f "$BOOT_HUNG_FILE" "$BOOT_PID_FILE"
    : > "$CONSOLE_LOG"
    watch_boot_start >/dev/null 2>&1 &
    watchdog=$!
    set +e
    # shellcheck disable=SC2016 # expanded by the inner shell
    bash -c 'echo "$$" > "$1"; shift; exec timeout -k 60 "$@"' _ "$BOOT_PID_FILE" \
        "${KASAN_BOOT_TIMEOUT:-25m}" \
        vng --run "$KDIR" --memory 3072M --append no5lvl --exec "$PAYLOAD" 2>&1 | tee "$CONSOLE_LOG"
    vng_rc=${PIPESTATUS[0]}
    kill "$watchdog" 2>/dev/null
    wait "$watchdog" 2>/dev/null
    set -e
    if [ "$vng_rc" -eq 124 ] || [ -e "$BOOT_HUNG_FILE" ]; then
        if ! grep -qE "$GUEST_OUTPUT_RE" "$CONSOLE_LOG"; then
            # No guest output at all: vng/QEMU never got the guest going.
            # That is a runner/startup hang, not the module: retry it.
            if [ "$attempt" -lt "$MAX_BOOT_ATTEMPTS" ]; then
                echo "::warning title=KASAN boot did not start::vng produced no guest output within ${BOOT_START_TIMEOUT}s (attempt $attempt of $MAX_BOOT_ATTEMPTS): runner/QEMU startup hang, not the module. Retrying."
                attempt=$((attempt + 1))
                continue
            fi
            echo "::error title=KASAN boot did not start::vng produced no guest output within ${BOOT_START_TIMEOUT}s on any of $MAX_BOOT_ATTEMPTS attempts: runner/QEMU startup hang, not the module."
            exit 1
        fi
        echo "::error title=KASAN boot timeout::vng exceeded ${KASAN_BOOT_TIMEOUT:-25m} on attempt $attempt; partial log in $CONSOLE_LOG. The guest had started, so treat it as a hang inside the guest, not a slow runner."
    fi

    # An early-boot finding (before the payload starts) is runner noise
    # unrelated to the module, but it taints the kernel and disables
    # further KASAN/lockdep reports, so the run cannot be trusted as a
    # pass either. Retry the boot instead of failing or ignoring it.
    marker=$(grep -n 'AC_KASAN_BOOT: pre-insmod' "$CONSOLE_LOG" | tail -n1 | cut -d: -f1 || true)
    # Not grep -q: with pipefail, grep exiting early on the first match
    # can SIGPIPE a still-writing head (large boot prefix) and turn the
    # pipeline -- and thus this check -- into a false negative.
    if [ -n "$marker" ] && head -n "$marker" "$CONSOLE_LOG" | grep -E "$FINDINGS_RE" >/dev/null; then
        # Keep the discarded boot: the next attempt's tee overwrites $CONSOLE_LOG,
        # and without the evidence nobody can see how often this happens.
        cp "$CONSOLE_LOG" "$REPO_ROOT/kasan-console.boot-noise-$attempt.log"
        if [ "$attempt" -lt "$MAX_BOOT_ATTEMPTS" ]; then
            echo "::warning title=KASAN boot noise::discarded boot $attempt of $MAX_BOOT_ATTEMPTS (finding before the module loaded); see kasan-console.boot-noise-$attempt.log"
            echo "WARN: finding during early boot (before the module loaded); KASAN/lockdep are blind after it. Retrying boot." >&2
            attempt=$((attempt + 1))
            continue
        fi
        echo "FAIL: early-boot finding on every one of $MAX_BOOT_ATTEMPTS attempts; module testing would be blind. See $CONSOLE_LOG and kasan-console.boot-noise-*.log." >&2
        exit 1
    fi
    break
done

if ! grep -q "AC_KASAN_BOOT: payload complete" "$CONSOLE_LOG"; then
    echo "FAIL: payload never reported completion -- boot, insmod, or the in-VM script likely crashed/hung before finishing. See $CONSOLE_LOG." >&2
    exit 1
fi

# The module must have loaded with every defense active, and must see itself
# in its own module walk. A missing marker fails as well.
if ! grep -q "AC_KASAN_BOOT: load self-test ok" "$CONSOLE_LOG"; then
    echo "FAIL: the module loaded DEGRADED, or its load-time self-test didn't pass. See $CONSOLE_LOG." >&2
    exit 1
fi
if ! grep -q "AC_KASAN_BOOT: module walk ok" "$CONSOLE_LOG"; then
    echo "FAIL: the module walk doesn't list the anticheat module itself. See $CONSOLE_LOG." >&2
    exit 1
fi

# SCAN_BEGIN.starttime must match /proc field 22 exactly (field, unit and
# source-task check). MISMATCH always fails; MATCH is mandatory once the
# payload has completed, not merely informational.
if grep -q "AC_KASAN_BOOT: starttime MISMATCH" "$CONSOLE_LOG"; then
    echo "FAIL: SCAN_BEGIN starttime does not match /proc/<pid>/stat field 22. See $CONSOLE_LOG." >&2
    exit 1
fi
if ! grep -q "AC_KASAN_BOOT: starttime MATCH" "$CONSOLE_LOG"; then
    echo "FAIL: payload completed without AC_KASAN_BOOT: starttime MATCH. See $CONSOLE_LOG." >&2
    exit 1
fi

# The in-VM payload runs as real root: split mode must have really
# started its sandboxed worker (status reports split, scan not
# inconclusive).  FAIL, or a missing marker, fails the run -- same
# mandatory-marker discipline as starttime above.
if grep -q "AC_KASAN_BOOT: privsep fixture setup FAIL" "$CONSOLE_LOG"; then
    echo "FAIL: KASAN privsep fixture setup failed in the VM (tmpfs/mkdir/manifest), not a worker failure. See $CONSOLE_LOG." >&2
    exit 1
fi
if grep -q "AC_KASAN_BOOT: privsep worker FAIL" "$CONSOLE_LOG"; then
    echo "FAIL: split-mode privsep worker did not run in the VM (AC_KASAN_BOOT: privsep worker FAIL). See $CONSOLE_LOG." >&2
    exit 1
fi
if ! grep -q "AC_KASAN_BOOT: privsep worker ok" "$CONSOLE_LOG"; then
    echo "FAIL: payload completed without AC_KASAN_BOOT: privsep worker ok. See $CONSOLE_LOG." >&2
    exit 1
fi
if grep -q "AC_KASAN_BOOT: privsep periodic fixture setup FAIL" "$CONSOLE_LOG"; then
    echo "FAIL: KASAN privsep periodic fixture setup failed in the VM (tmpfs/mkdir/daemon run), not a worker failure. See $CONSOLE_LOG." >&2
    exit 1
fi
if grep -q "AC_KASAN_BOOT: privsep periodic FAIL" "$CONSOLE_LOG"; then
    # The guest's line carries the actual reason (missing warning,
    # daemon exit rc, shutdown failure); a clean warning followed by a
    # bad exit is still a failure, but not a missing-warning one.
    periodic_fail_line=$(grep "AC_KASAN_BOOT: privsep periodic FAIL" "$CONSOLE_LOG" | tail -n1 | tr -d '\r')
    echo "FAIL: periodic split-mode daemon check failed in the VM: ${periodic_fail_line}. See $CONSOLE_LOG." >&2
    exit 1
fi
if ! grep -q "AC_KASAN_BOOT: privsep periodic ok" "$CONSOLE_LOG"; then
    echo "FAIL: payload completed without AC_KASAN_BOOT: privsep periodic ok. See $CONSOLE_LOG." >&2
    exit 1
fi

echo "== checking captured console output for KASAN/lockdep/oops findings =="
# Pass/fail is this grep, not the ioctl_fuzz harness's own exit code --
# consistent with that harness's own header comment: its exit code only
# reflects whether *userspace* survived, not the kernel.
if grep -qE "$FINDINGS_RE" "$CONSOLE_LOG"; then
    echo "FAIL: kernel-side finding detected in the console log above." >&2
    exit 1
fi

echo "PASS: kernel survived the real ioctl fuzz harness + CLI exercise under KASAN+lockdep with no findings"
