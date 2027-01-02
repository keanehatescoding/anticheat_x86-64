#!/bin/bash
# mock_test.sh — run the daemon CLI end-to-end against a userspace mock of
# /dev/anticheat (test/libmock_anticheat.so via LD_PRELOAD).
#
# Exercises every command and code path without a kernel module or root:
#   status, protect/list/unprotect, scan (+hash baselines), syscalls
#   (clean AND compromised), modules (hidden module detection), vmcheck
#   (CPUID/DMI, needs no mock -- see its own section below), events,
#   lock/unlock, and the monitoring daemon (incl. graceful SIGTERM exit).
#
# Build:  make test-mock
set -u

cd "$(dirname "$0")/.." || exit 1

export LD_PRELOAD="$PWD/test/libmock_anticheat.so"
export AC_MOCK_ROOT=1
export AC_MOCK_STATE="/tmp/ac_mock_state_$$"
export AC_BASELINE_DIR="/tmp/ac_baselines_$$"

FAIL=0

pass() { printf '  \033[1;32mPASS\033[0m  %s\n' "$*"; }
fail() { printf '  \033[1;31mFAIL\033[0m  %s\n' "$*"; FAIL=1; }

# expect_rc <desc> <want_rc> <cmd...>
expect_rc() {
    local desc="$1" want="$2"; shift 2
    "$@" >/dev/null 2>&1
    local rc=$?
    if [ "$rc" -eq "$want" ]; then pass "$desc (rc=$rc)"; else fail "$desc (want rc=$want, got $rc)"; fi
}

# expect_out <desc> <needle> <cmd...>
expect_out() {
    local desc="$1" needle="$2"; shift 2
    local out
    out=$("$@" 2>&1)
    if printf '%s' "$out" | grep -qF "$needle"; then
        pass "$desc"
    else
        fail "$desc (missing '$needle'); output: $(printf '%s' "$out" | head -2)"
    fi
}

rm -f "$AC_MOCK_STATE"
mkdir -p "$AC_BASELINE_DIR"

# scan + hash the anticheat binary *itself*: after `exec`, the process is the
# scanner, so /proc/PID/mem is readable without ptrace privileges (yama scope).
# $BASHPID must expand inside the daemon's eval'd context, not here
# shellcheck disable=SC2016
SELFSCAN='exec ./anticheat scan --pid $BASHPID'

echo "== basic CLI =="
expect_rc  "help"                     0 ./anticheat help
expect_rc  "unknown command"          1 ./anticheat bogus

echo "== status =="
expect_rc  "status"                   0 ./anticheat status
expect_out "status: version"          "version"        ./anticheat status

echo "== protect / list / unprotect =="
expect_rc  "protect --pid \$\$"        0 ./anticheat protect --pid $$
expect_out "list shows pid"            "$$"             ./anticheat list
expect_out "list shows jit=no by default" "jit=no"      ./anticheat list
expect_rc  "unprotect (before jit re-protect)" 0 ./anticheat unprotect --pid $$
expect_rc  "protect --pid \$\$ --jit"  0 ./anticheat protect --pid $$ --jit
expect_out "list shows jit=yes"        "jit=yes"        ./anticheat list
expect_rc  "re-protect --pid \$\$ (drop --jit)" 0 ./anticheat protect --pid $$
expect_out "list updates jit=no on re-protect" "jit=no" ./anticheat list
expect_rc  "protect --comm bash"      0 ./anticheat protect --comm bash
expect_rc  "unprotect"                0 ./anticheat unprotect --pid $$

echo "== protect / unprotect: the pid must still be the same process (#36) =="
START=$(./anticheat scan --pid $$ 2>/dev/null | sed -n 's/^start-time: //p')
expect_rc  "protect, another start time" 1 ./anticheat protect --pid $$ --starttime $((START + 1))
expect_out "protect, another start time: says why" "another process now" \
    ./anticheat protect --pid $$ --starttime $((START + 1))
if ./anticheat list | grep -qw -- "$$"; then
    fail "protect, another start time: protected pid $$ anyway"
else
    pass "protect, another start time: nothing protected"
fi
expect_rc  "protect, the start time that scan printed" 0 ./anticheat protect --pid $$ --starttime "$START"
expect_rc  "unprotect, another start time" 1 ./anticheat unprotect --pid $$ --starttime $((START + 1))
expect_out "unprotect, another start time: still protected" "$$" ./anticheat list
expect_rc  "unprotect, the right start time" 0 ./anticheat unprotect --pid $$ --starttime "$START"
expect_rc  "protect --comm, pid reused after the match" 1 \
    env AC_MOCK_PID_REUSED=1 ./anticheat protect --comm bash
expect_out "protect --comm, pid reused: says why" "another process now" \
    env AC_MOCK_PID_REUSED=1 ./anticheat protect --comm bash
expect_rc  "protect --pid, no start time: not checked" 0 \
    env AC_MOCK_PID_REUSED=1 ./anticheat protect --pid $$
expect_rc  "unprotect --pid, no start time: not checked" 0 \
    env AC_MOCK_PID_REUSED=1 ./anticheat unprotect --pid $$
for bad in 0 -1 12x '' 99999999999999999999; do
    expect_out "--starttime '$bad' refused" "invalid --starttime" \
        ./anticheat protect --pid $$ --starttime "$bad"
done
expect_out "--starttime needs --pid" "requires --pid" ./anticheat protect --comm bash --starttime 5
expect_out "--starttime with --pid and --comm refused" "cannot be combined" \
    ./anticheat protect --pid $$ --comm bash --starttime 5

echo "== protect --comm: exe-basename precision (issue #69) =="
# pid_of_comm() now prefers matching /proc/<pid>/exe's basename (the
# executable's real, untruncated name) over the raw /proc/<pid>/comm
# string (silently truncated by the kernel to TASK_COMM_LEN-1 = 15
# chars), falling back to the comm string only when /proc/<pid>/exe isn't
# usable. Exercise both paths against real background processes -- this
# scans the real /proc, not the mocked ioctl ABI, so it needs actual
# pids on disk, not just mock state.
AC_TESTBIN_DIR=$(mktemp -d "${TMPDIR:-/tmp}/ac_testbin.XXXXXX") || exit 1
# /proc/<pid>/exe reports the resolved path, so resolve any symlink in
# TMPDIR once here; wait_for_exe compares against paths built from this.
AC_TESTBIN_DIR=$(realpath "$AC_TESTBIN_DIR") || exit 1

# Wait for a just-forked child to actually exec the binary it was
# started with. Until it does, /proc/<pid>/exe still points at the
# shell's binary and /proc/<pid>/comm is still the shell's name, so
# neither the exe-basename nor the comm-string match can find it yet.
# Without this wait the --comm assertions race the child's exec and
# fail intermittently on a loaded machine (the same race the deleted-exe
# case below already had to wait out).
wait_for_exe() {
    local pid="$1" exe="$2"
    for _ in $(seq 1 50); do
        [ "$(readlink "/proc/$pid/exe" 2>/dev/null)" = "$exe" ] && return 0
        # the child is gone (it never exec'd, or exec failed): nothing to
        # wait for any more
        [ -d "/proc/$pid" ] || return 1
        sleep 0.1
    done
    return 1
}

# The binaries below are renamed copies, so they must not depend on their
# own name: where /bin/sleep is a multicall binary (uutils coreutils), a
# copy under another name dies with "unknown program". Build a tiny
# standalone sleeper once and copy that instead.
AC_SLEEPER_SRC="$AC_TESTBIN_DIR/sleeper.c"
AC_SLEEPER_BIN="$AC_TESTBIN_DIR/sleeper.bin"
printf '%s\n' '#include <unistd.h>' \
    'int main(void) { sleep(30); return 0; }' > "$AC_SLEEPER_SRC"
# CC is expanded unquoted on purpose, as the Makefile does, so a value like
# CC='ccache gcc' (compiler plus arguments) still works.
${CC:-cc} -o "$AC_SLEEPER_BIN" "$AC_SLEEPER_SRC" || {
    echo "FAIL could not build the test sleeper with ${CC:-cc}"
    exit 1
}

# > 15 chars, so the old comm-string-only match couldn't have found this
# pid at all (comm would read back truncated) -- only the exe-basename
# match can.
AC_LONGNAME="ac69-exe-match-longname-$$"
cp "$AC_SLEEPER_BIN" "$AC_TESTBIN_DIR/$AC_LONGNAME"
chmod +x "$AC_TESTBIN_DIR/$AC_LONGNAME"
"$AC_TESTBIN_DIR/$AC_LONGNAME" &
AC_LONGPID=$!
if ! wait_for_exe "$AC_LONGPID" "$AC_TESTBIN_DIR/$AC_LONGNAME"; then
    fail "child $AC_LONGPID never exec'd $AC_LONGNAME (test setup broken)"
fi
expect_rc  "protect --comm matches full (>15-char) exe basename" 0 \
    ./anticheat protect --comm "$AC_LONGNAME"
expect_out "list shows exe-basename-matched pid" "$AC_LONGPID" ./anticheat list
./anticheat unprotect --pid "$AC_LONGPID" >/dev/null 2>&1
kill "$AC_LONGPID" 2>/dev/null
wait "$AC_LONGPID" 2>/dev/null

# <= 15 chars, then the backing file is deleted while the process keeps
# running: /proc/<pid>/exe now resolves to "... (deleted)", which
# exe_path_matches() deliberately treats as unusable -- this must fall
# back to the original /proc/<pid>/comm string match, not fail outright.
AC_SHORTNAME="ac69delfb$$"
AC_SHORTNAME="${AC_SHORTNAME:0:15}"
cp "$AC_SLEEPER_BIN" "$AC_TESTBIN_DIR/$AC_SHORTNAME"
chmod +x "$AC_TESTBIN_DIR/$AC_SHORTNAME"
"$AC_TESTBIN_DIR/$AC_SHORTNAME" &
AC_DELPID=$!
# Wait for the child to actually exec the copied binary before deleting
# it out from under it -- deleting too early can still catch it mid-fork,
# in which case /proc/<pid>/exe would resolve to nothing (ENOENT) instead
# of "... (deleted)", and the fallback-to-comm-string assertion below
# would flake intermittently.
if ! wait_for_exe "$AC_DELPID" "$AC_TESTBIN_DIR/$AC_SHORTNAME"; then
    fail "child $AC_DELPID never exec'd $AC_SHORTNAME (test setup broken)"
fi
rm -f "$AC_TESTBIN_DIR/$AC_SHORTNAME"
expect_rc  "protect --comm falls back to comm string (exe deleted)" 0 \
    ./anticheat protect --comm "$AC_SHORTNAME"
expect_out "list shows comm-fallback-matched pid" "$AC_DELPID" ./anticheat list
./anticheat unprotect --pid "$AC_DELPID" >/dev/null 2>&1
kill "$AC_DELPID" 2>/dev/null
wait "$AC_DELPID" 2>/dev/null

rm -rf "$AC_TESTBIN_DIR"

echo "== protect: kernel-thread rejection (issue #69) =="
# The real module now rejects PF_KTHREAD tasks in ac_add_prot_task(); the
# mock mirrors that with a userspace analog (empty /proc/<pid>/cmdline --
# see is_kthread_like() in mock_anticheat.c) so this end-to-end path is
# covered without root or a loaded module. kthreadd is the ancestor of
# every kernel thread and always has an empty cmdline, so it's a stable,
# always-present stand-in target.
AC_KPID=$(pgrep -x kthreadd 2>/dev/null | head -1)
if [ -n "$AC_KPID" ] && [ -r "/proc/$AC_KPID/cmdline" ]; then
    expect_rc "protect --pid <kernel thread> is rejected" 1 \
        ./anticheat protect --pid "$AC_KPID"
else
    echo "  (skipped: kthreadd not found/readable on this system)"
fi

echo "== scan (VMA + RWX) =="
expect_rc  "scan --pid \$\$"           0 ./anticheat scan --pid $$
expect_out "scan summary"              "VMA(s)"         ./anticheat scan --pid $$
expect_out "scan discovery start-time" "start-time:"   ./anticheat scan --pid $$

echo "== memory-integrity baselines (self-scan) =="
expect_rc  "scan --hash --save"       0 bash -c "$SELFSCAN --hash --save"
expect_rc  "scan --hash --check"      0 bash -c "$SELFSCAN --hash --check"
expect_out "baseline matches"          "matches baseline" bash -c "$SELFSCAN --hash --check"

echo "== syscall integrity (clean + compromised) =="
expect_rc  "syscalls clean"           0 ./anticheat syscalls
expect_out "syscalls OK message"       "no hooks detected" ./anticheat syscalls
expect_out "syscalls: boot baseline shown" "boot baseline" ./anticheat syscalls
expect_rc  "syscalls compromised -> rc 2" 2 env AC_MOCK_HOOKED=1 ./anticheat syscalls
expect_out "syscalls alert"            "COMPROMISED"    env AC_MOCK_HOOKED=1 ./anticheat syscalls

echo "== syscall integrity: in-text redirect baseline (#63) =="
expect_rc  "syscalls redirected -> rc 2" 2 env AC_MOCK_REDIRECT=1 ./anticheat syscalls
expect_out "syscalls redirect alert"   "COMPROMISED"    env AC_MOCK_REDIRECT=1 ./anticheat syscalls
expect_out "syscalls redirect count"   "redirected       : 1" env AC_MOCK_REDIRECT=1 ./anticheat syscalls
expect_out "syscalls checksum mismatch" "MISMATCH"      env AC_MOCK_REDIRECT=1 ./anticheat syscalls

echo "== syscall integrity: checksum-only mismatch (#63 review fix) =="
# Handler churn that flips the whole-table checksum without tripping any
# per-slot hook/redirect counter (e.g. a slot going non-zero -> 0) must
# still be reported as COMPROMISED with a non-zero exit code, not silently
# swallowed by a verdict that only looks at out->hooked/out->redirected.
expect_rc  "syscalls checksum-only -> rc 2" 2 env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat syscalls
expect_out "syscalls checksum-only alert" "COMPROMISED"  env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat syscalls
expect_out "syscalls checksum-only mismatch shown" "MISMATCH" env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat syscalls
expect_out "syscalls checksum-only hooked/redirected both zero" "hooked           : 0" env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat syscalls

echo "== hidden module detection =="
expect_rc  "modules -> rc 2 (hidden)" 2 ./anticheat modules
expect_out "modules: hidden count"     "hidden modules: 1" ./anticheat modules
expect_out "modules: hidden name"      "hidden_rootkit" ./anticheat modules

echo "== vmcheck =="
# Pure userspace CPUID/DMI reads -- doesn't touch /dev/anticheat at all,
# so this needs no mock and its outcome (hypervisor detected or not)
# genuinely depends on whatever machine runs this test. Assert structure
# (exits 0, prints the expected header) rather than a specific outcome,
# which would be wrong on a bare-metal dev machine and right in CI (a
# virtualized GitHub Actions runner) or vice versa.
expect_rc  "vmcheck"                  0 ./anticheat vmcheck
expect_out "vmcheck header"            "VM/hypervisor check:" ./anticheat vmcheck
expect_out "vmcheck CPUID line"        "CPUID hypervisor bit" ./anticheat vmcheck
expect_out "vmcheck DMI line"          "DMI/SMBIOS strings"   ./anticheat vmcheck

echo "== posture =="
# Each condition has its cases in test/posture_test.c. This is about the
# command: the options, the exit codes and AC_POSTURE_ROOT.
POSTURE_ROOT=$(mktemp -d)
expect_rc  "posture"                  0 ./anticheat posture
expect_out "posture header"            "Platform posture:" ./anticheat posture
expect_out "posture is advisory"       "This is advice." ./anticheat posture
expect_rc  "posture: unknown option"  1 ./anticheat posture --require-posture=other
expect_rc  "posture: nothing readable" 0 env AC_POSTURE_ROOT="$POSTURE_ROOT" ./anticheat posture
expect_out "posture: names a fake root" "read from $POSTURE_ROOT" \
    env AC_POSTURE_ROOT="$POSTURE_ROOT" ./anticheat posture
expect_rc  "posture: unknown fails the required one" 2 \
    env AC_POSTURE_ROOT="$POSTURE_ROOT" ./anticheat posture --require-posture=eac-v2
(
    cd "$POSTURE_ROOT" || exit 1
    sec=sys/kernel/security efi=sys/firmware/efi/efivars
    mkdir -p $sec/tpm0 $efi sys/class/tpm/tpm0 sys/class/iommu/dmar0 \
        sys/kernel/iommu_groups/0 sys/module/module/parameters proc/sys/kernel
    printf '\006\000\000\000\001' > $efi/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c
    echo 2 > sys/class/tpm/tpm0/tpm_version_major
    echo log > $sec/tpm0/binary_bios_measurements
    echo 'none [integrity] confidentiality' > $sec/lockdown
    echo lockdown,yama,bpf > $sec/lsm
    echo Y > sys/module/module/parameters/sig_enforce
    echo 1 > proc/sys/kernel/kexec_load_disabled
    echo DMA-FQ > sys/kernel/iommu_groups/0/type
    echo quiet > proc/cmdline
)
expect_rc  "posture: all conditions hold" 0 \
    env AC_POSTURE_ROOT="$POSTURE_ROOT" ./anticheat posture --require-posture=eac-v2
echo 0 > "$POSTURE_ROOT/proc/sys/kernel/kexec_load_disabled"
expect_rc  "posture: one doesn't hold" 2 \
    env AC_POSTURE_ROOT="$POSTURE_ROOT" ./anticheat posture --require-posture=eac-v2
expect_rc  "posture: only a report by default" 0 \
    env AC_POSTURE_ROOT="$POSTURE_ROOT" ./anticheat posture
rm -rf "$POSTURE_ROOT"

echo "== events =="
expect_out "events: ptrace denied"     "PTRACE-DENIED"  env AC_MOCK_ATTACK=1 ./anticheat events
expect_out "events: info"              "INFO"           ./anticheat events

echo "== status: privsep mode =="
# As root the worker can really start, and the mode is "split" in both cases.
# AC_MOCK_ROOT also makes `id -u` say 0, so ask the kernel.
if [ "$(awk '/^Uid:/ { print $2 }' /proc/self/status)" -ne 0 ]; then
    expect_out "status: auto falls back" \
        "privsep (vulkan json): unavailable-fallback (monolithic fallback)" \
        env -u AC_VKLAYER_SPLIT AC_PRIVSEP=auto ./anticheat status
    expect_out "status: required doesn't" \
        "privsep (vulkan json): unavailable-required (AC_PRIVSEP=required; no fallback" \
        env -u AC_VKLAYER_SPLIT AC_PRIVSEP=required ./anticheat status
fi
expect_out "status: privsep off" "privsep (vulkan json): monolithic (off via" \
    env AC_PRIVSEP=off ./anticheat status

echo "== lock / unlock =="
expect_rc  "lock"                     0 ./anticheat lock
expect_out "status: locked"            "locked            : 1" ./anticheat status
expect_rc  "unlock"                   0 ./anticheat unlock
expect_out "status: unlocked"          "locked            : 0" ./anticheat status

echo "== error paths =="
expect_rc  "scan without --pid"       1 ./anticheat scan
expect_rc  "protect without args"     1 ./anticheat protect

echo "== daemon/module ABI version handshake =="
# Matching version: the daemon's compiled-in AC_IOCTL_VERSION vs. what the
# mock reports (default, unmodified) -- start must get past the handshake
# and into its normal run loop, so a short foreground run that exits
# cleanly on SIGTERM proves the check didn't reject a healthy pairing.
out=$(timeout -k 2 --preserve-status 2 ./anticheat start --foreground 2>&1)
rc=$?
if [ "$rc" -eq 0 ]; then pass "start: matching version proceeds"; else fail "start: matching version (rc=$rc)"; fi

# Mismatched version: die() fires before any fork, so this returns
# immediately with no timeout needed -- a hang here would itself be a bug.
# The expected daemon-side version is read from anticheat.h rather than
# hardcoded, so this doesn't silently go stale the next time
# AC_IOCTL_VERSION is bumped.
daemon_ioctl_version=$(sed -n 's/^#define AC_IOCTL_VERSION \([0-9]\+\)/\1/p' src/anticheat.h)
case "$daemon_ioctl_version" in
    ''|*[!0-9]*)
        echo "mock_test.sh: couldn't extract a numeric AC_IOCTL_VERSION from src/anticheat.h" >&2
        exit 1
        ;;
esac
expect_rc  "start: mismatched version fails fast" 1 \
    env AC_MOCK_VERSION=99 ./anticheat start --foreground
expect_out "start: mismatched version error names both versions" \
    "version mismatch" env AC_MOCK_VERSION=99 ./anticheat start --foreground
expect_out "start: mismatched version error names daemon's version" \
    "AC_IOCTL_VERSION=$daemon_ioctl_version" env AC_MOCK_VERSION=99 ./anticheat start --foreground
expect_out "start: mismatched version error names module's version" \
    "version=99" env AC_MOCK_VERSION=99 ./anticheat start --foreground
expect_out "start: mismatched version error refuses to start" \
    "refusing to start" env AC_MOCK_VERSION=99 ./anticheat start --foreground

# The handshake is not start-only (#29): every subcommand that opens the
# device must refuse a stale module before it parses structs whose layout
# may differ from what that module speaks.
expect_rc  "status: mismatched version fails fast" 1 \
    env AC_MOCK_VERSION=99 ./anticheat status
expect_out "status: mismatch error names both versions" \
    "version mismatch" env AC_MOCK_VERSION=99 ./anticheat status
expect_rc  "scan: mismatched version fails fast" 1 \
    env AC_MOCK_VERSION=99 ./anticheat scan --pid 1
expect_out "protect: mismatch error names the daemon's version" \
    "AC_IOCTL_VERSION=$daemon_ioctl_version" \
    env AC_MOCK_VERSION=99 ./anticheat protect --pid 1

echo "== monitoring daemon (start --foreground) =="
# --preserve-status: report the command's own exit status; a clean exit after
# SIGTERM is rc=0, a hang is caught by -k (SIGKILL -> 137).
out=$(timeout -k 2 --preserve-status 4 env AC_MOCK_ATTACK=1 ./anticheat start --foreground 2>&1)
rc=$?
if [ "$rc" -eq 0 ]; then pass "start: clean exit on SIGTERM"; else fail "start (rc=$rc)"; fi
if printf '%s' "$out" | grep -q "PTRACE-DENIED"; then
    pass "start: PTRACE alert logged"
else
    fail "start: no PTRACE alert"
fi
if printf '%s' "$out" | grep -q "hidden from /proc/modules"; then
    pass "start: hidden-module alert"
else
    fail "start: no hidden-module alert"
fi

# Syscall-hook alerts should be logged once per rising edge (via the ring
# drain), not once per 5s poll -- see #52. The daemon's periodic syscall
# check runs immediately, then again every 5s, so a 7s run crosses that
# second poll with margin. A single CRIT line here proves the alert both
# fires end-to-end through the ring AND stays deduplicated across more
# than one poll -- a 4s run would exit before the second poll and pass
# even if the old per-poll re-emit regressed.
hooked_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_HOOKED=1 ./anticheat start --foreground 2>&1)
hooked_crit_count=$(printf '%s' "$hooked_out" | grep -c "SYSCALL-HOOK")
if [ "$hooked_crit_count" -eq 1 ]; then
    pass "start: syscall-hook alert logged exactly once"
else
    fail "start: expected exactly 1 SYSCALL-HOOK log line, got $hooked_crit_count"
fi

# Same rising-edge dedup proof as above, for the boot-baseline in-text
# redirect check (AC_EV_SYSCALL_REDIRECT, #63) -- distinct event type from
# SYSCALL-HOOK, so this also proves the two aren't conflated.
redirect_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_REDIRECT=1 ./anticheat start --foreground 2>&1)
redirect_crit_count=$(printf '%s' "$redirect_out" | grep -c "SYSCALL-REDIRECT")
if [ "$redirect_crit_count" -eq 1 ]; then
    pass "start: syscall-redirect alert logged exactly once"
else
    fail "start: expected exactly 1 SYSCALL-REDIRECT log line, got $redirect_crit_count"
fi

# Ring overflow (#89): AC_MOCK_FLOOD evicts the rising-edge SYSCALL-HOOK
# event before the drain sees it, as a ptrace-denial flood would on the
# real 256-entry overwrite-oldest ring. The daemon must log the drops and
# then, one check period later, the still-hooked table level-triggered.
# A 7s run crosses the second check (t=0, t=5).
flood_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_HOOKED=1 AC_MOCK_REDIRECT=1 AC_MOCK_FLOOD=1 \
    ./anticheat start --foreground 2>&1)
if printf '%s' "$flood_out" | grep -q "event ring overflow"; then
    pass "start: ring drops logged"
else
    fail "start: ring drops not logged"
fi
if [ "$(printf '%s' "$flood_out" | grep -c "SYSCALL-HOOK")" -eq 0 ] &&
   [ "$(printf '%s' "$flood_out" | grep -c "still hooked")" -eq 1 ]; then
    pass "start: evicted syscall hook logged level-triggered once"
else
    fail "start: evicted syscall hook not logged level-triggered exactly once"
fi
if [ "$(printf '%s' "$flood_out" | grep -c "still redirected")" -eq 1 ]; then
    pass "start: evicted syscall redirect logged level-triggered once"
else
    fail "start: evicted syscall redirect not logged level-triggered exactly once"
fi
# ...and without a flood the ring event alone covers it: the hook and
# redirect runs above must not also produce the level-triggered line.
if printf '%s%s' "$hooked_out" "$redirect_out" | grep -q "still hooked\|still redirected"; then
    fail "start: level-triggered syscall line fired without a lost event"
else
    pass "start: no level-triggered syscall line when the ring event arrived"
fi

# checksum_mismatch has no matching kernel event (see #63 review fix), so
# unlike the two cases above this dedup is entirely daemon-side, in
# check_syscalls_periodic()'s own rising-edge state -- a distinct code
# path from the ring-drain dedup exercised above, so it needs its own
# proof of both "fires at all" and "stays deduplicated across polls".
checksum_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_CHECKSUM_ONLY=1 ./anticheat start --foreground 2>&1)
checksum_crit_count=$(printf '%s' "$checksum_out" | grep -c "checksum mismatch")
if [ "$checksum_crit_count" -eq 1 ]; then
    pass "start: checksum-only mismatch alert logged exactly once"
else
    fail "start: expected exactly 1 checksum mismatch log line, got $checksum_crit_count"
fi
# Periodic scheduler on CLOCK_MONOTONIC (#88): AC_MOCK_CLOCK_STEP steps
# time() an hour backwards right after the first syscall check sets its
# 5s deadline. On wall-clock scheduling that deadline would sit an hour
# in the future and the second check would never come; a 7s run must
# still see both.
step_out=$(timeout -k 2 --preserve-status 7 \
    env AC_MOCK_CLOCK_STEP=1 ./anticheat start --foreground 2>&1)
step_check_count=$(printf '%s' "$step_out" | grep -c "mock: CHECK_SYSCALLS")
if [ "$step_check_count" -ge 2 ]; then
    pass "start: periodic checks survive a backwards clock step ($step_check_count syscall checks)"
else
    fail "start: expected >=2 syscall checks across a backwards clock step, got $step_check_count"
fi
echo "== scan --check-hooks (mock) =="
# shellcheck disable=SC2016 # $BASHPID is intentional: it must expand inside the inner bash -c, not the outer
expect_out "scan --check-hooks hooked" "render hook" bash -c 'AC_MOCK_HOOK_LIB="libvulkan.so.1:vkQueuePresentKHR:hooked" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-hooks'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# shellcheck disable=SC2016
expect_out "scan --check-hooks clean" "clean" bash -c 'AC_MOCK_HOOK_LIB="libvulkan.so.1:vkQueuePresentKHR:clean" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-hooks'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# shellcheck disable=SC2016
expect_out "scan --check-hooks inconclusive" "could not verify" bash -c 'AC_MOCK_HOOK_LIB="libvulkan.so.1:vkQueuePresentKHR:inconclusive" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-hooks'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# shellcheck disable=SC2016
expect_out "scan --check-hooks no mock -> not loaded" "not loaded" bash -c 'exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-hooks'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'

echo "== scan --check-preload / --check-vklayers / --check-implicit-layers (mock) =="
# shellcheck disable=SC2016
expect_out "scan --check-preload detects LD_PRELOAD" "LD_PRELOAD check: /tmp/evil.so" bash -c 'AC_MOCK_ENVIRON="LD_PRELOAD=/tmp/evil.so" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-preload'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# shellcheck disable=SC2016
expect_out "scan --check-preload not set" "not set" bash -c 'AC_MOCK_ENVIRON="EMPTY=1" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-preload'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# ld.so acts on the last LD_PRELOAD= entry, so that is the one to show: a
# benign entry in front must not hide it (#29). LD_AUDIT loads libraries
# the same way and is reported alongside.
# shellcheck disable=SC2016
expect_out "scan --check-preload reports the last LD_PRELOAD entry" "LD_PRELOAD check: /tmp/evil.so" bash -c 'AC_MOCK_ENVIRON="LD_PRELOAD=libMangoHud.so;A=1;LD_PRELOAD=/tmp/evil.so" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-preload'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# shellcheck disable=SC2016
expect_out "scan --check-preload detects LD_AUDIT" "LD_AUDIT check: /tmp/audit.so" bash -c 'AC_MOCK_ENVIRON="LD_AUDIT=/tmp/audit.so" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-preload'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# An empty envp entry (a bare NUL in /proc/<pid>/environ) is valid and must
# not end the scan -- a leading "" used to hide everything after it (#87).
# shellcheck disable=SC2016
expect_out "scan --check-preload sees past an empty environ entry" "LD_PRELOAD check: /tmp/evil.so" bash -c 'AC_MOCK_ENVIRON=";LD_PRELOAD=/tmp/evil.so" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-preload'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# shellcheck disable=SC2016
expect_out "scan --check-vklayers sees past empty environ entries" "VK_INSTANCE_LAYERS=VK_LAYER_test" bash -c 'AC_MOCK_ENVIRON="A=1;;;VK_INSTANCE_LAYERS=VK_LAYER_test" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-vklayers'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# shellcheck disable=SC2016
expect_out "scan --check-vklayers detects" "VK_INSTANCE_LAYERS=VK_LAYER_test" bash -c 'AC_MOCK_ENVIRON="VK_INSTANCE_LAYERS=VK_LAYER_test" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-vklayers'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# shellcheck disable=SC2016
expect_out "scan --check-implicit-layers detects mock" "VK_LAYER_mock" bash -c 'AC_MOCK_MANIFEST="VK_LAYER_mock:/tmp/fake.so" exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID --check-implicit-layers'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'

echo "== anon-exec growth and --jit downgrade (mock) =="
# shellcheck disable=SC2016
expect_out "scan anon-exec count override" "anon-exec" bash -c 'AC_MOCK_ANON_EXEC_COUNT=5 exec bash -c '\''LD_PRELOAD="$0" AC_MOCK_ROOT=1 AC_MOCK_STATE="$1" exec ./anticheat scan --pid $BASHPID'\'' "$LD_PRELOAD" "$AC_MOCK_STATE"'
# periodic anon-exec growth: protect a sleep, run daemon with short interval, check that growth is logged
sleep 30 &
ANON_PID=$!
./anticheat protect --pid $ANON_PID >/dev/null 2>&1
anon_out=$(timeout -k 2 --preserve-status 4 env AC_MOCK_ANON_EXEC_COUNT=2 AC_SCAN_CHECK_INTERVAL=1 ./anticheat start --foreground 2>&1)
if printf '%s' "$anon_out" | grep -q "new anonymous executable"; then pass "periodic anon-exec growth detected"; else fail "periodic anon-exec growth not detected"; fi
./anticheat unprotect --pid $ANON_PID >/dev/null 2>&1 || true
kill $ANON_PID 2>/dev/null; wait $ANON_PID 2>/dev/null || true
# jit downgrade: same but with --jit, should log WARNING not CRIT for that pid
sleep 30 &
JIT_PID=$!
./anticheat protect --pid $JIT_PID --jit >/dev/null 2>&1
jit_out=$(timeout -k 2 --preserve-status 4 env AC_MOCK_ANON_EXEC_COUNT=2 AC_SCAN_CHECK_INTERVAL=1 ./anticheat start --foreground 2>&1)
if printf '%s' "$jit_out" | grep -q "expected for a JIT-marked"; then pass "jit downgrade to WARNING"; else fail "jit downgrade not observed"; fi
if printf '%s' "$jit_out" | grep -q "possible code injection after process start"; then
    # The jitter (non-jit anticheat pid itself) will still log CRIT for itself - filter to our JIT pid
    if printf '%s' "$jit_out" | grep "pid $JIT_PID" | grep -q "possible code injection"; then
        fail "jit pid should not log CRIT"
    else
        pass "jit pid correctly not CRIT"
    fi
else
    # No CRIT at all is also ok if only jit pid was protected and anticheat pid not counted
    pass "jit periodic no unexpected CRIT for jit pid"
fi
./anticheat unprotect --pid $JIT_PID >/dev/null 2>&1 || true
kill $JIT_PID 2>/dev/null; wait $JIT_PID 2>/dev/null || true

echo "== periodic LD_PRELOAD / VK-layer / implicit-layer intervals (mock) =="
# These checks should warn at most once per pid (environ is static), so a short daemon run with 1s intervals should log exactly once
sleep 30 &
PER_PID=$!
./anticheat protect --pid $PER_PID >/dev/null 2>&1
# Create a child that has the environ we want to fake via AC_MOCK_ENVIRON? Instead we run daemon with AC_MOCK_ENVIRON set so every protected pid appears to have LD_PRELOAD
per_out=$(timeout -k 2 --preserve-status 4 env AC_MOCK_ENVIRON="LD_PRELOAD=/tmp/evil.so;LD_AUDIT=/tmp/audit.so" AC_LD_PRELOAD_CHECK_INTERVAL=1 AC_VK_LAYER_CHECK_INTERVAL=1 AC_IMPLICIT_LAYER_CHECK_INTERVAL=1 AC_RENDER_HOOK_CHECK_INTERVAL=1 AC_SCAN_CHECK_INTERVAL=1 ./anticheat start --foreground 2>&1)
# The property under test is "warn once per pid", not "once per interval",
# so scope the count to the pid this test actually protected — the same
# shape the --jit check above uses. Counting every LD_PRELOAD line in the
# output instead makes the assertion depend on how many protected pids
# earlier tests left behind in the shared mock state, which is why it had
# to be bounded by a guess (1..10) and why it failed intermittently when
# that guess was off by one (#70). Against a single known pid the bound is
# exact: a genuine warn-every-interval regression would produce ~4 lines
# for this pid in 4s at a 1s interval, where the daemon's per-pid
# suppression must produce exactly 1.
per_ld_count=$(printf '%s' "$per_out" | grep -c "pid $PER_PID (.*LD_PRELOAD=/tmp/evil.so" || true)
if [ "$per_ld_count" -eq 1 ]; then pass "periodic LD_PRELOAD warned exactly once for pid $PER_PID"; else fail "periodic LD_PRELOAD count $per_ld_count for pid $PER_PID, expected 1"; fi
per_audit_count=$(printf '%s' "$per_out" | grep -c "pid $PER_PID (.*LD_AUDIT=/tmp/audit.so" || true)
if [ "$per_audit_count" -eq 1 ]; then pass "periodic LD_AUDIT warned exactly once for pid $PER_PID"; else fail "periodic LD_AUDIT count $per_audit_count for pid $PER_PID, expected 1"; fi
./anticheat unprotect --pid $PER_PID >/dev/null 2>&1 || true
kill $PER_PID 2>/dev/null; wait $PER_PID 2>/dev/null || true

# run_helper <desc> <helper> [VAR=value...]
# A test program with its own PASS/FAIL lines. It gets an empty mock state of
# its own: it drains the event ring and protects its own child.
run_helper() {
    local desc="$1" helper="$2"; shift 2
    local state="$AC_MOCK_STATE.helper" out rc
    rm -f "$state"
    out=$(timeout -k 2 60 env AC_MOCK_STATE="$state" "$@" "$helper" 2>&1)
    rc=$?
    rm -f "$state"
    if [ "$rc" -eq 0 ]; then
        pass "$desc"
    else
        fail "$desc (rc=$rc): $(printf '%s' "$out" | grep -v '^PASS')"
    fi
}

echo "== begin/get/end pagination, caps and GET_EVENTS blocking (mock) =="
run_helper "pagination: results within the caps" ./test/pagination_test
run_helper "pagination: results over the caps are truncated, block_ms is clamped" \
    ./test/pagination_test AC_MOCK_PAGINATION=1

echo "== process_vm_readv/writev against a protected process (mock) =="
run_helper "process_vm: denied with ESRCH and reported" ./test/process_vm_test
run_helper "process_vm: denied, reported and the attacker killed" \
    ./test/process_vm_test AC_MOCK_ATTACK=1


echo
if [ "$FAIL" -eq 0 ]; then
    printf '\033[1;32mALL MOCK TESTS PASSED\033[0m\n'
else
    printf '\033[1;31mSOME MOCK TESTS FAILED\033[0m\n'
fi
exit "$FAIL"
