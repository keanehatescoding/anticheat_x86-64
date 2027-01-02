#!/bin/bash
# test.sh — end-to-end live test for the kernel anticheat.
# Requires root (loads a kernel module). Run:  sudo ./test.sh
set -u

cd "$(dirname "$0")" || exit 1
VICTIM_PID=""
DAEMON_PID=""
REPORT_SERVER_PID=""
MIGTEST_PID=""
SPAWNTEST_PID=""
CLONEVMTEST_PID=""
CLONEVM_CHILD=""
AC_TMPDIR=""
RHT_BG=""
FAILED=0

say()  { printf '\033[1;34m[TEST]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m  PASS\033[0m  %s\n' "$*"; }
bad()  { printf '\033[1;31m  FAIL\033[0m  %s\n' "$*"; FAILED=1; }

# cleanup is invoked via trap below; shellcheck cannot always see that
# shellcheck disable=SC2317,SC2329
cleanup() {
    [ -n "$VICTIM_PID" ] && kill "$VICTIM_PID" 2>/dev/null
    [ -n "$DAEMON_PID" ] && kill "$DAEMON_PID" 2>/dev/null
    [ -n "$REPORT_SERVER_PID" ] && kill "$REPORT_SERVER_PID" 2>/dev/null
    [ -n "$MIGTEST_PID" ] && kill -9 "$MIGTEST_PID" 2>/dev/null
    [ -n "$SPAWNTEST_PID" ] && kill -9 "$SPAWNTEST_PID" 2>/dev/null
    [ -n "$CLONEVMTEST_PID" ] && kill -9 "$CLONEVMTEST_PID" 2>/dev/null
    # render_hook_test sleeps forever after READY; an interrupted run
    # must not leave it behind.
    [ -n "$RHT_BG" ] && kill -9 "$RHT_BG" 2>/dev/null
    if [ -n "$CLONEVM_CHILD" ]; then
        ./anticheat unprotect --pid "$CLONEVM_CHILD" >/dev/null 2>&1
        kill -9 "$CLONEVM_CHILD" 2>/dev/null
    fi
    [ -n "$AC_TMPDIR" ] && rm -rf "$AC_TMPDIR"
    sleep 0.2
    rmmod anticheat 2>/dev/null
}
trap cleanup EXIT

[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }
command -v strace >/dev/null 2>&1 || { echo "strace is required (used by ptrace-denial checks)"; exit 1; }
# Every log, database, FIFO and pidfile below lives in this directory. It is
# mode 0700 with a random name, so another user cannot plant a symlink at a
# path this script is about to write as root. cleanup() removes it.
AC_TMPDIR="$(mktemp -d)" || { echo "mktemp -d failed"; exit 1; }

say "building"
make >/dev/null 2>&1 || { echo "build failed"; exit 1; }
make priv-drop-test >/dev/null 2>&1 || { echo "priv-drop-test build failed"; exit 1; }
make thread-exit-migration-test >/dev/null 2>&1 || { echo "thread-exit-migration-test build failed"; exit 1; }
make thread-spawn-after-protect-test >/dev/null 2>&1 || { echo "thread-spawn-after-protect-test build failed"; exit 1; }
make clone-vm-exec-test >/dev/null 2>&1 || { echo "clone-vm-exec-test build failed"; exit 1; }

say "loading anticheat.ko"
rmmod anticheat 2>/dev/null
insmod ./anticheat.ko || { echo "insmod failed — check dmesg"; exit 1; }
sleep 0.3

say "status"
./anticheat status || bad "status"

say "syscall table integrity"
if ./anticheat syscalls; then ok "syscall table clean"; else bad "syscall check"; fi

say "module enumeration"
if MODS_OUT=$(./anticheat modules); then ok "modules listed"; else bad "modules"; fi
# #82: ac_module_sane() used to reject every real module on x86-64, so the
# walk came back empty (and "clean") -- the exit status alone can't tell.
MODS_N=$(printf '%s\n' "$MODS_OUT" | sed -n 's/^\([0-9]\+\) modules in kernel list:$/\1/p')
if [ "${MODS_N:-0}" -gt 0 ]; then
    ok "kernel module walk saw $MODS_N modules"
else
    bad "kernel module walk saw no modules (hidden-module cross-check is dead)"
fi

say "ioctl hardening: fd opened as root, then privileges dropped"
if ./test/priv_drop_test; then
    ok "ioctl correctly rejected after privilege drop"
else
    rc=$?
    if [ "$rc" -eq 2 ]; then
        bad "priv_drop_test environment problem (see stderr above)"
    else
        bad "ioctl NOT rejected after privilege drop (see stderr above)"
    fi
fi

say "protecting a victim process (a bash that will fork a child)"
# 1800s, not 300s: this process must stay alive across the entire rest of
# the suite (its last use is the "unprotect + cleanup" section near the
# end). A fixed 300s cap already came within one added test block of
# expiring mid-run as the suite grew -- give real headroom instead of
# re-tuning this number every time a new section is added. The exit trap
# (line 19) kills it regardless of how far the script gets.
CHILD_PIDFILE="$AC_TMPDIR/child.pid"
bash -c 'sleep 1800 & echo $! > "$1"; wait' _ "$CHILD_PIDFILE" &
VICTIM_PID=$!
if ./anticheat protect --pid "$VICTIM_PID" >/dev/null; then
    ok "protected pid $VICTIM_PID"
else
    bad "protect"
fi

say "fork inheritance: child of protected process should inherit"
sleep 0.5
CHILD_PID=$(cat "$CHILD_PIDFILE" 2>/dev/null)
rm -f "$CHILD_PIDFILE"
if [ -n "$CHILD_PID" ] && ./anticheat list | grep -qw -- "$CHILD_PID"; then
    ok "child pid $CHILD_PID inherited protection"
else
    bad "fork inheritance (child pid was '$CHILD_PID')"
fi

say "registry dedup: pthread_create() after protection must not add a second entry (ac_clone_ret)"
# exec: without it SPAWNTEST_PID is the brace-group subshell, so the
# kill -9 below reaps only that and leaks the (root) helper, which keeps
# test.sh's stderr open. Same for the other coprocs below.
coproc SPAWNTEST { exec ./test/thread_spawn_after_protect_test; }
# -t bounds every read below: if the helper hangs instead of writing the
# expected protocol line, a plain read would block test.sh forever instead
# of reaching the failure checks and cleanup path further down.
read -r -t 5 _ SPAWN_MAIN_TID <&"${SPAWNTEST[0]}" || SPAWN_MAIN_TID=""
if [ -n "$SPAWN_MAIN_TID" ]; then
    if ./anticheat protect --pid "$SPAWN_MAIN_TID" >/dev/null; then
        ok "protected leader tid $SPAWN_MAIN_TID (worker spawns after this)"
    else
        bad "protect leader tid $SPAWN_MAIN_TID"
    fi

    # unblock the leader now that protection is in place; it spawns the
    # worker thread (a CLONE_THREAD clone of an already-protected task)
    # only after this point.
    echo go >&"${SPAWNTEST[1]}"

    # Two independent lines follow, in either order: WORKER_TID (printed by
    # the new thread, which can start running before the parent's clone()
    # syscall -- and thus ac_clone_ret() -- has actually returned) and
    # SPAWN_DONE (printed by the parent strictly after pthread_create()
    # returns, which cannot happen until ac_clone_ret() already ran). Only
    # SPAWN_DONE proves the registry decision has landed; wait for both
    # rather than sleeping a fixed amount.
    SPAWN_WORKER_TID=""
    SPAWN_DONE_SEEN=0
    for _ in 1 2; do
        read -r -t 5 tag val <&"${SPAWNTEST[0]}" || break
        case "$tag" in
            WORKER_TID) SPAWN_WORKER_TID="$val" ;;
            SPAWN_DONE) SPAWN_DONE_SEEN=1 ;;
        esac
    done

    if [ "$SPAWN_DONE_SEEN" -ne 1 ]; then
        bad "thread_spawn_after_protect_test never reported SPAWN_DONE; registry check would be unsynchronized"
    elif [ -n "$SPAWN_WORKER_TID" ]; then
        LISTED=$(./anticheat list)
        WORKER_LISTED=$(printf '%s' "$LISTED" | grep -c "$SPAWN_WORKER_TID")
        if [ "$WORKER_LISTED" -eq 0 ]; then
            ok "worker tid $SPAWN_WORKER_TID got no independent registry entry"
        else
            bad "worker tid $SPAWN_WORKER_TID has its own registry entry (duplicate; list: $LISTED)"
        fi
    else
        bad "thread_spawn_after_protect_test did not report WORKER_TID"
    fi

    ./anticheat unprotect --pid "$SPAWN_MAIN_TID" >/dev/null 2>&1
else
    bad "thread_spawn_after_protect_test did not report MAIN_TID"
fi
kill -9 "$SPAWNTEST_PID" 2>/dev/null
wait "$SPAWNTEST_PID" 2>/dev/null
SPAWNTEST_PID=""

say "exec from a CLONE_VM child keeps the still-running parent protected (#83)"
# plain: CLONE_VM only; parent: + CLONE_PARENT (child's real_parent is not
# the task it shares the mm with); vfork: + CLONE_VFORK.
for CLONEVM_MODE in plain parent vfork; do
    coproc CLONEVMTEST { exec ./test/clone_vm_exec_test "$CLONEVM_MODE"; }
    # -t bounds every read below: if the helper hangs instead of writing the
    # expected protocol line, a plain read would block test.sh forever instead
    # of reaching the failure checks and cleanup path further down.
    read -r -t 5 _ CLONEVM_PARENT <&"${CLONEVMTEST[0]}" || CLONEVM_PARENT=""
    if [ -n "$CLONEVM_PARENT" ]; then
        if ./anticheat protect --pid "$CLONEVM_PARENT" >/dev/null; then
            ok "[$CLONEVM_MODE] protected clone_vm parent pid $CLONEVM_PARENT (child clones+execs after this)"
        else
            bad "[$CLONEVM_MODE] protect clone_vm parent pid $CLONEVM_PARENT"
        fi

        # unblock the parent now that protection is in place; it clones a
        # CLONE_VM child (flavour per $CLONEVM_MODE, never CLONE_THREAD)
        # sharing its own live mm, and the child immediately execs.
        echo go >&"${CLONEVMTEST[1]}"

        # Two lines follow, in either order: CHILD_PID (printed by the parent
        # strictly after clone() returns) and EXEC_CHILD (printed by the
        # exec'd image itself, proving the exec completed; same pid).
        CLONEVM_CHILD=""
        EXEC_SEEN=0
        for _ in 1 2; do
            read -r -t 10 tag val <&"${CLONEVMTEST[0]}" || break
            case "$tag" in
                CHILD_PID) CLONEVM_CHILD="$val" ;;
                EXEC_CHILD) EXEC_SEEN=1; CLONEVM_CHILD="$val" ;;
            esac
        done

        if [ "$EXEC_SEEN" -ne 1 ] || [ -z "$CLONEVM_CHILD" ]; then
            bad "[$CLONEVM_MODE] clone_vm_exec_test child never reported EXEC_CHILD; exec may not have happened"
            # The coproc kill below reaches only the parent; a child that
            # reported CHILD_PID but never exec'd would outlive it.
            if [ -n "$CLONEVM_CHILD" ]; then
                ./anticheat unprotect --pid "$CLONEVM_CHILD" >/dev/null 2>&1
                kill -9 "$CLONEVM_CHILD" 2>/dev/null
                CLONEVM_CHILD=""
            fi
        else
            # Registration rides an async workqueue: poll for the child's new
            # image, then the parent must still be listed -- and still be
            # listed after the dust settles, since the #83 unregister landed
            # asynchronously from that same workqueue.
            CHILD_LISTED=0
            for _ in $(seq 1 20); do
                if ./anticheat list | grep -qw -- "$CLONEVM_CHILD"; then
                    CHILD_LISTED=1
                    break
                fi
                sleep 0.5
            done
            if [ "$CHILD_LISTED" -ne 1 ]; then
                bad "[$CLONEVM_MODE] exec'd CLONE_VM child $CLONEVM_CHILD never inherited protection"
            else
                ok "[$CLONEVM_MODE] exec'd CLONE_VM child $CLONEVM_CHILD inherited protection"
            fi
            sleep 2
            LISTED=$(./anticheat list)
            if printf '%s' "$LISTED" | grep -qw -- "$CLONEVM_PARENT"; then
                ok "[$CLONEVM_MODE] parent pid $CLONEVM_PARENT stayed protected across the CLONE_VM child exec"
            else
                bad "[$CLONEVM_MODE] parent pid $CLONEVM_PARENT lost protection when its CLONE_VM child exec'd (list: $LISTED)"
            fi
            ./anticheat unprotect --pid "$CLONEVM_CHILD" >/dev/null 2>&1
            kill -9 "$CLONEVM_CHILD" 2>/dev/null
            CLONEVM_CHILD=""
        fi

        ./anticheat unprotect --pid "$CLONEVM_PARENT" >/dev/null 2>&1
    else
        bad "[$CLONEVM_MODE] clone_vm_exec_test did not report PARENT_PID"
    fi
    kill -9 "$CLONEVMTEST_PID" 2>/dev/null
    wait "$CLONEVMTEST_PID" 2>/dev/null
    CLONEVMTEST_PID=""
done

say "registry survives leader-only exit: mm-keyed entry needs no migration (#62)"
coproc MIGTEST { exec ./test/thread_exit_migration_test; }
read -r _ MAIN_TID <&"${MIGTEST[0]}"
read -r _ WORKER_TID <&"${MIGTEST[0]}"
if [ -n "$MAIN_TID" ] && [ -n "$WORKER_TID" ]; then
    # Baseline: confirm an attach to the worker actually succeeds before
    # protection is in place. Without this, an unrelated strace failure
    # (e.g. rc=127 for a missing binary) would be indistinguishable from a
    # real denial in the post-exit check below and silently pass it.
    # A successful attach to a live, unprotected process doesn't return on
    # its own -- strace stays attached tracing until the target exits -- so
    # `timeout` kills it and rc=124 is the expected (not a failure) result
    # here, same as everywhere else in this file that reads rc=124 as
    # "hung attached".
    timeout 3 strace -p "$WORKER_TID" -e trace=none >/dev/null 2>&1
    baseline_rc=$?
    if [ "$baseline_rc" -ne 0 ] && [ "$baseline_rc" -ne 124 ]; then
        bad "ptrace baseline attach to worker tid $WORKER_TID failed before protection (rc=$baseline_rc); skipping leader-exit ptrace-denial check"
    fi

    if ./anticheat protect --pid "$MAIN_TID" >/dev/null; then
        ok "protected leader tid $MAIN_TID (worker tid $WORKER_TID stays alive after it exits)"
    else
        bad "protect leader tid $MAIN_TID"
    fi

    # unblock the leader thread now that protection is in place; it calls
    # pthread_exit() (not exit()/exit_group()), so only it exits while the
    # worker thread -- and the process's mm -- keep running.
    echo go >&"${MIGTEST[1]}"
    sleep 0.5

    # The registry is keyed by mm_struct, not task_struct (#62): the
    # leader thread exiting doesn't touch the shared mm at all, so the
    # entry just stays exactly as it was -- still listed under MAIN_TID,
    # the pid it was registered under, never re-pointed at WORKER_TID.
    # There's no migration event to observe any more; the only thing
    # worth asserting here is that protection didn't silently disappear.
    LISTED=$(./anticheat list)
    if printf '%s' "$LISTED" | grep -qw -- "$MAIN_TID"; then
        ok "registry entry still listed under leader tid $MAIN_TID after it exited (no migration needed)"
    else
        bad "registry entry disappeared after leader-only exit (list: $LISTED)"
    fi

    if [ "$baseline_rc" -eq 0 ] || [ "$baseline_rc" -eq 124 ]; then
        timeout 3 strace -p "$WORKER_TID" -e trace=none >/dev/null 2>&1
        rc=$?
        if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]; then
            ok "ptrace attach to surviving worker thread still denied (rc=$rc)"
        else
            bad "protection lost after leader exit (rc=$rc; 124 = hung attached)"
        fi
    fi

    # DEL_PROC resolves by mm, not by exact pid: unprotecting via the
    # worker's tid (a thread that was never itself named at protect time)
    # must still clear the one entry covering their shared mm.
    if ./anticheat unprotect --pid "$WORKER_TID" >/dev/null; then
        ok "unprotect via a sibling (non-registered) tid succeeded"
    else
        bad "unprotect via a sibling tid"
    fi
    sleep 0.2
    if ./anticheat list | grep -qw -- "$MAIN_TID"; then
        bad "still listed as protected after unprotect"
    else
        ok "no longer listed as protected after unprotect"
    fi
else
    bad "thread_exit_migration_test did not report MAIN_TID/WORKER_TID (got MAIN_TID='$MAIN_TID' WORKER_TID='$WORKER_TID')"
fi
kill -9 "$MIGTEST_PID" 2>/dev/null
wait "$MIGTEST_PID" 2>/dev/null
MIGTEST_PID=""

say "ptrace denial: attempting to attach to the protected process"
# rc=124 means strace stayed attached until the timeout (denial FAILED).
# A clean denial exits immediately with a non-zero, non-124 status.
timeout 3 strace -p "$VICTIM_PID" -e trace=none >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]; then
    ok "ptrace attach to protected process failed (rc=$rc)"
else
    bad "ptrace attach not denied (rc=$rc; 124 = hung attached)"
fi

sleep 0.5
# events are drained on read, so capture once and grep for both kinds
EVENTS=$(./anticheat events)
if printf '%s' "$EVENTS" | grep -q "PTRACE-DENIED"; then ok "PTRACE-DENIED event logged"; else bad "no ptrace event"; fi
if printf '%s' "$EVENTS" | grep -q "FORK"; then ok "FORK event logged"; else bad "no fork event"; fi

say "pid-namespace resolution: protect --pid inside another namespace via --ns-of"
# --comm already works across pid namespaces for free (it walks /proc from
# the daemon's own, ancestor-namespace view, which already shows
# host-visible pids for descendant-namespace tasks). --ns-of is for the
# narrower case where a caller only has a raw in-namespace pid number
# (e.g. 1, the new namespace's own "init") and a separate host-resolvable
# reference pid known to live in that same namespace.
if unshare --pid --mount-proc --fork -- true >/dev/null 2>&1; then
    unshare --pid --mount-proc --fork -- sleep 300 &
    NSPID_UNSHARE=$!
    sleep 0.3
    # unshare --fork's direct child becomes pid 1 *inside* the new
    # namespace while still being an ordinary host process with a normal
    # host-visible pid; $! above is the outer unshare(1) wrapper itself
    # (still in the host namespace), so pgrep -P is needed to find the
    # real namespaced victim -- same wrapper-vs-real-child problem as the
    # sudo -u case solved earlier in this file.
    NSPID_HOST=$(pgrep -P "$NSPID_UNSHARE" -f "sleep 300")
    if [ -n "$NSPID_HOST" ]; then
        if ./anticheat protect --pid 1 --ns-of "$NSPID_HOST" >/dev/null 2>&1; then
            LIST_OUT=$(./anticheat list 2>&1)
            # t->pid is always the root/init-namespace number, so a
            # correct resolution shows the HOST pid here, not the literal
            # "1" that was given on the command line -- that's the proof
            # --ns-of actually resolved relative to the sandboxed
            # namespace instead of the daemon's own.
            if printf '%s' "$LIST_OUT" | grep -q "pid $NSPID_HOST "; then
                ok "pid 1 inside the new namespace resolved to host pid $NSPID_HOST"
            else
                bad "protect --ns-of did not register the expected host pid (got: $LIST_OUT)"
            fi
            ./anticheat unprotect --pid "$NSPID_HOST" >/dev/null 2>&1
        else
            bad "protect --pid 1 --ns-of $NSPID_HOST failed"
        fi
    else
        bad "could not capture the host pid of the namespaced victim"
    fi
    kill "$NSPID_UNSHARE" "$NSPID_HOST" 2>/dev/null
    wait "$NSPID_UNSHARE" 2>/dev/null
else
    say "unshare --pid/--mount-proc not available/permitted here, skipping"
fi

say "memory scan (RWX + anon-exec detection)"
SCAN_OUT=$(./anticheat scan --pid "$VICTIM_PID")
if [ -n "$SCAN_OUT" ]; then ok "scan ok"; else bad "scan"; fi
# vdso is present in every process's address space and has no backing
# file, so a correct scan must find at least one anon-exec mapping here —
# this is what makes AC_EV_ANON_EXEC's baseline-delta design testable
# without actually injecting shellcode into the victim.
if printf '%s' "$SCAN_OUT" | grep -qE 'anon-exec'; then
    ok "anon-exec detection found at least one mapping (expect vdso)"
else
    bad "anon-exec detection found nothing (expected vdso at minimum)"
fi

say "render-hook check (Vulkan present-call) against a real, untampered process"
# Find whatever process on this machine currently has libvulkan.so loaded --
# game or not, this proves the check works against a real target rather than
# only exercising the "not loaded, skip" path. Not every machine will have
# one running; that's a skip, not a failure.
VK_PID=""
for m in /proc/[0-9]*/maps; do
    if grep -q libvulkan "$m" 2>/dev/null; then
        VK_PID=$(basename "$(dirname "$m")")
        break
    fi
done
if [ -n "$VK_PID" ]; then
    HOOK_OUT=$(./anticheat scan --pid "$VK_PID" --check-hooks 2>&1)
    if printf '%s' "$HOOK_OUT" | grep -q "vkQueuePresentKHR clean"; then
        ok "vkQueuePresentKHR matched reference copy (pid $VK_PID)"
    elif printf '%s' "$HOOK_OUT" | grep -q "render hook"; then
        bad "unexpected hook flagged on an untampered process (pid $VK_PID)"
    else
        bad "render-hook check produced neither clean nor hook result"
    fi
    say "render-hook check: does it actually catch a real hook?"
    # The check above only proves the true-negative case (an untampered
    # process reads as clean). A detector that never fires is useless, so
    # also prove the true-positive case: self-hook vkQueuePresentKHR in a
    # throwaway process and confirm the scan flags it. Gated on the same
    # $VK_PID (i.e. this machine has a working Vulkan install) so a
    # machine without libvulkan skips both checks together instead of
    # this one failing for an unrelated environment reason.
    make render-hook-test >/dev/null 2>&1
    # render_hook_test loops forever once ready, so it can't be waited on
    # normally; read its one line of startup output from a FIFO instead.
    FIFO="$AC_TMPDIR/render_hook.fifo"
    mkfifo "$FIFO"
    setsid ./test/render_hook_test >"$FIFO" 2>&1 &
    HOOK_BG=$!
    HOOK_LINE=$(timeout 5 head -n1 "$FIFO")
    rm -f "$FIFO"
    HOOK_PID=$(printf '%s' "$HOOK_LINE" | sed -n 's/^READY pid=\([0-9]*\)$/\1/p')
    if [ -n "$HOOK_PID" ]; then
        DETECT_OUT=$(./anticheat scan --pid "$HOOK_PID" --check-hooks 2>&1)
        if printf '%s' "$DETECT_OUT" | grep -q "render hook"; then
            ok "self-hooked vkQueuePresentKHR correctly flagged (pid $HOOK_PID)"
        else
            bad "self-hooked vkQueuePresentKHR was NOT flagged (pid $HOOK_PID)"
        fi

        say "render-hook check: periodic monitoring loop, not just one-shot scan"
        # Both checks above only exercise `scan --check-hooks` on demand.
        # Prove the daemon's own monitoring loop (start) catches the same
        # hook on its own -- this is the actual deployed behavior, the
        # one-shot command is a diagnostic tool on top of it.
        if ./anticheat protect --pid "$HOOK_PID" >/dev/null 2>&1; then
            AC_RENDER_HOOK_CHECK_INTERVAL=2 ./anticheat start --foreground \
                >"$AC_TMPDIR/ac_render_hook_test.log" 2>&1 &
            RENDER_DAEMON_PID=$!
            sleep 4
            if grep -q "render hook detected" "$AC_TMPDIR/ac_render_hook_test.log"; then
                ok "periodic monitoring loop detected the self-hooked process"
            else
                bad "periodic monitoring loop did not detect the self-hooked process"
            fi
            kill "$RENDER_DAEMON_PID" 2>/dev/null
            wait "$RENDER_DAEMON_PID" 2>/dev/null
            rm -f "$AC_TMPDIR/ac_render_hook_test.log"
        else
            bad "could not protect render_hook_test pid for the periodic check"
        fi

        kill "$HOOK_PID" 2>/dev/null
        wait "$HOOK_PID" 2>/dev/null
    else
        bad "render_hook_test did not report READY (output: $HOOK_LINE)"
        kill "$HOOK_BG" 2>/dev/null
        wait "$HOOK_BG" 2>/dev/null
    fi

    say "render-hook check: catches a hook past the old fixed 32-byte window"
    # The check used to compare a fixed first-32-bytes window; it now
    # compares the symbol's whole ELF-declared size instead (see
    # load_render_reference()). vkQueuePresentKHR is 81 bytes on real
    # systems -- patch offset 40 is comfortably past the old window and
    # comfortably inside the real function, so this specifically proves
    # the new capability, not just that hooks at byte 0 are still caught
    # (the test above already covers that).
    OFFFIFO="$AC_TMPDIR/render_hook_off40.fifo"
    mkfifo "$OFFFIFO"
    setsid ./test/render_hook_test libvulkan.so.1 vkQueuePresentKHR 40 >"$OFFFIFO" 2>&1 &
    OFFHOOK_BG=$!
    OFFHOOK_LINE=$(timeout 5 head -n1 "$OFFFIFO")
    rm -f "$OFFFIFO"
    OFFHOOK_PID=$(printf '%s' "$OFFHOOK_LINE" | sed -n 's/^READY pid=\([0-9]*\)$/\1/p')
    if [ -n "$OFFHOOK_PID" ]; then
        OFFDETECT_OUT=$(./anticheat scan --pid "$OFFHOOK_PID" --check-hooks 2>&1)
        if printf '%s' "$OFFDETECT_OUT" | grep -q "render hook"; then
            ok "hook at offset 40 (past the old 32-byte window) correctly flagged (pid $OFFHOOK_PID)"
        else
            bad "hook at offset 40 was NOT flagged -- past-window detection regressed (pid $OFFHOOK_PID)"
        fi
        kill "$OFFHOOK_PID" 2>/dev/null
        wait "$OFFHOOK_PID" 2>/dev/null
    else
        bad "offset-40 render_hook_test did not report READY (output: $OFFHOOK_LINE)"
        kill "$OFFHOOK_BG" 2>/dev/null
        wait "$OFFHOOK_BG" 2>/dev/null
    fi
else
    say "no process with libvulkan loaded found on this machine, skipping both render-hook checks"
fi

say "render-hook check (GLX/OpenGL) against a real, untampered process"
GL_PID=""
for m in /proc/[0-9]*/maps; do
    if grep -q "libGL\.so" "$m" 2>/dev/null; then
        GL_PID=$(basename "$(dirname "$m")")
        break
    fi
done
if [ -n "$GL_PID" ]; then
    GLHOOK_OUT=$(./anticheat scan --pid "$GL_PID" --check-hooks 2>&1)
    if printf '%s' "$GLHOOK_OUT" | grep -q "glXSwapBuffers clean"; then
        ok "glXSwapBuffers matched reference copy (pid $GL_PID)"
    elif printf '%s' "$GLHOOK_OUT" | grep -q "render hook"; then
        bad "unexpected hook flagged on an untampered process (pid $GL_PID)"
    else
        bad "render-hook check produced neither clean nor hook result for GLX"
    fi

    say "render-hook check (GLX/OpenGL): does it actually catch a real hook?"
    make render-hook-test >/dev/null 2>&1
    GLFIFO="$AC_TMPDIR/render_hook_gl.fifo"
    mkfifo "$GLFIFO"
    setsid ./test/render_hook_test libGL.so.1 glXSwapBuffers >"$GLFIFO" 2>&1 &
    GLHOOK_BG=$!
    GLHOOK_LINE=$(timeout 5 head -n1 "$GLFIFO")
    rm -f "$GLFIFO"
    GLHOOK_PID=$(printf '%s' "$GLHOOK_LINE" | sed -n 's/^READY pid=\([0-9]*\)$/\1/p')
    if [ -n "$GLHOOK_PID" ]; then
        GLDETECT_OUT=$(./anticheat scan --pid "$GLHOOK_PID" --check-hooks 2>&1)
        if printf '%s' "$GLDETECT_OUT" | grep -q "render hook"; then
            ok "self-hooked glXSwapBuffers correctly flagged (pid $GLHOOK_PID)"
        else
            bad "self-hooked glXSwapBuffers was NOT flagged (pid $GLHOOK_PID)"
        fi

        say "render-hook check (GLX/OpenGL): periodic monitoring loop, not just one-shot scan"
        if ./anticheat protect --pid "$GLHOOK_PID" >/dev/null 2>&1; then
            AC_RENDER_HOOK_CHECK_INTERVAL=2 ./anticheat start --foreground \
                >"$AC_TMPDIR/ac_gl_render_hook_test.log" 2>&1 &
            GLRENDER_DAEMON_PID=$!
            sleep 4
            if grep -q "render hook detected" "$AC_TMPDIR/ac_gl_render_hook_test.log"; then
                ok "periodic monitoring loop detected the self-hooked GLX process"
            else
                bad "periodic monitoring loop did not detect the self-hooked GLX process"
            fi
            kill "$GLRENDER_DAEMON_PID" 2>/dev/null
            wait "$GLRENDER_DAEMON_PID" 2>/dev/null
            rm -f "$AC_TMPDIR/ac_gl_render_hook_test.log"
        else
            bad "could not protect GL render_hook_test pid for the periodic check"
        fi

        kill "$GLHOOK_PID" 2>/dev/null
        wait "$GLHOOK_PID" 2>/dev/null
    else
        bad "GL render_hook_test did not report READY (output: $GLHOOK_LINE)"
        kill "$GLHOOK_BG" 2>/dev/null
        wait "$GLHOOK_BG" 2>/dev/null
    fi
else
    say "no process with libGL loaded found on this machine, skipping both GLX render-hook checks"
fi

say "render-hook check (EGL) against a real, untampered process"
EGL_PID=""
for m in /proc/[0-9]*/maps; do
    if grep -q "libEGL\.so" "$m" 2>/dev/null; then
        EGL_PID=$(basename "$(dirname "$m")")
        break
    fi
done
if [ -n "$EGL_PID" ]; then
    EGLHOOK_OUT=$(./anticheat scan --pid "$EGL_PID" --check-hooks 2>&1)
    if printf '%s' "$EGLHOOK_OUT" | grep -q "eglSwapBuffers clean"; then
        ok "eglSwapBuffers matched reference copy (pid $EGL_PID)"
    elif printf '%s' "$EGLHOOK_OUT" | grep -q "render hook"; then
        bad "unexpected hook flagged on an untampered process (pid $EGL_PID)"
    else
        bad "render-hook check produced neither clean nor hook result for EGL"
    fi

    say "render-hook check (EGL): does it actually catch a real hook?"
    make render-hook-test >/dev/null 2>&1
    EGLFIFO="$AC_TMPDIR/render_hook_egl.fifo"
    mkfifo "$EGLFIFO"
    setsid ./test/render_hook_test libEGL.so.1 eglSwapBuffers >"$EGLFIFO" 2>&1 &
    EGLHOOK_BG=$!
    EGLHOOK_LINE=$(timeout 5 head -n1 "$EGLFIFO")
    rm -f "$EGLFIFO"
    EGLHOOK_PID=$(printf '%s' "$EGLHOOK_LINE" | sed -n 's/^READY pid=\([0-9]*\)$/\1/p')
    if [ -n "$EGLHOOK_PID" ]; then
        EGLDETECT_OUT=$(./anticheat scan --pid "$EGLHOOK_PID" --check-hooks 2>&1)
        if printf '%s' "$EGLDETECT_OUT" | grep -q "render hook"; then
            ok "self-hooked eglSwapBuffers correctly flagged (pid $EGLHOOK_PID)"
        else
            bad "self-hooked eglSwapBuffers was NOT flagged (pid $EGLHOOK_PID)"
        fi

        say "render-hook check (EGL): periodic monitoring loop, not just one-shot scan"
        if ./anticheat protect --pid "$EGLHOOK_PID" >/dev/null 2>&1; then
            AC_RENDER_HOOK_CHECK_INTERVAL=2 ./anticheat start --foreground \
                >"$AC_TMPDIR/ac_egl_render_hook_test.log" 2>&1 &
            EGLRENDER_DAEMON_PID=$!
            sleep 4
            if grep -q "render hook detected" "$AC_TMPDIR/ac_egl_render_hook_test.log"; then
                ok "periodic monitoring loop detected the self-hooked EGL process"
            else
                bad "periodic monitoring loop did not detect the self-hooked EGL process"
            fi
            kill "$EGLRENDER_DAEMON_PID" 2>/dev/null
            wait "$EGLRENDER_DAEMON_PID" 2>/dev/null
            rm -f "$AC_TMPDIR/ac_egl_render_hook_test.log"
        else
            bad "could not protect EGL render_hook_test pid for the periodic check"
        fi

        kill "$EGLHOOK_PID" 2>/dev/null
        wait "$EGLHOOK_PID" 2>/dev/null
    else
        bad "EGL render_hook_test did not report READY (output: $EGLHOOK_LINE)"
        kill "$EGLHOOK_BG" 2>/dev/null
        wait "$EGLHOOK_BG" 2>/dev/null
    fi
else
    say "no process with libEGL loaded found on this machine, skipping both EGL render-hook checks"
fi

# Launches render_hook_test with the given args. Sets RHT_PID (empty if it
# never reported READY) and RHT_LINE (its first output line -- READY, or
# the diagnostic it failed with). Called directly, not via $(...), so both
# stay visible to the caller and the helper is this shell's own child.
start_render_hook_test() {
    RHT_FIFO="$AC_TMPDIR/render_hook_rht.fifo"
    mkfifo "$RHT_FIFO"
    # Non-interactive shells don't put background jobs in their own
    # process group, so setsid execs in place and $! is the helper itself.
    setsid ./test/render_hook_test "$@" >"$RHT_FIFO" 2>&1 &
    RHT_BG=$!
    RHT_LINE=$(timeout 5 head -n1 "$RHT_FIFO")
    rm -f "$RHT_FIFO"
    RHT_PID=$(printf '%s' "$RHT_LINE" | sed -n 's/^READY pid=\([0-9]*\)$/\1/p')
    if [ -z "$RHT_PID" ]; then
        stop_render_hook_test
    fi
}

# Kills and reaps the helper start_render_hook_test() launched, and
# clears RHT_BG so cleanup() doesn't target a since-reused pid.
stop_render_hook_test() {
    [ -n "$RHT_BG" ] || return 0
    kill "$RHT_BG" 2>/dev/null
    wait "$RHT_BG" 2>/dev/null
    RHT_BG=
}

say "render-hook check: a lower-addressed decoy mapping can't hide a hook (#84)"
# The check used to take the lowest-addressed VMA whose basename merely
# *started with* libvulkan.so as the library's base. A cheat could hook
# the real vkQueuePresentKHR, then map a clean copy of the library below
# it: the check parsed and read the decoy and compared clean against
# clean. Now only executable mappings count, and every one is compared.
# remap-anon covers the flip side: the symbol's page swapped for an
# anonymous copy, so no file-backed mapping contains it any more.
if ! make render-hook-test >/dev/null 2>&1; then
    bad "could not build test/render_hook_test for the decoy checks"
    DECOY_MODES=""
else
    DECOY_MODES="decoy-ro decoy-x remap-anon"
fi
for DECOY_MODE in $DECOY_MODES; do
    start_render_hook_test libvulkan.so.1 vkQueuePresentKHR 0 "$DECOY_MODE"
    DECOY_PID=$RHT_PID
    if [ -z "$DECOY_PID" ]; then
        # Only a missing Vulkan loader is an environment skip; a decoy
        # mmap/dlinfo/mprotect failure is the test itself breaking.
        if printf '%s' "$RHT_LINE" | grep -q '^render_hook_test: dlopen libvulkan\.so\.1:'; then
            say "libvulkan.so.1 not loadable here, skipping $DECOY_MODE check"
        else
            bad "render_hook_test $DECOY_MODE did not start: $RHT_LINE"
        fi
        continue
    fi
    DECOY_OUT=$(./anticheat scan --pid "$DECOY_PID" --check-hooks 2>&1)
    if printf '%s' "$DECOY_OUT" | grep -q "render hook (Vulkan)"; then
        ok "hook with a $DECOY_MODE mapping correctly flagged (pid $DECOY_PID)"
    else
        bad "hook with a $DECOY_MODE mapping was NOT flagged (pid $DECOY_PID): $DECOY_OUT"
    fi
    stop_render_hook_test
done

say "render-hook check: a stray text page predicting into unrelated memory isn't a hook"
# Every executable mapping predicts where the symbol is, including one
# that maps only another page of the library's text by itself. That
# prediction lands outside the library load -- here on an anonymous page
# of 0xCC -- and a mismatch there must not override the clean real copy.
if [ -x ./test/render_hook_test ]; then
    start_render_hook_test libvulkan.so.1 vkQueuePresentKHR 0 stray-x
    if [ -n "$RHT_PID" ]; then
        STRAY_OUT=$(./anticheat scan --pid "$RHT_PID" --check-hooks 2>&1)
        if printf '%s' "$STRAY_OUT" | grep -q "vkQueuePresentKHR clean"; then
            ok "stray text page next to unrelated memory reads as clean (pid $RHT_PID)"
        else
            bad "stray text page made a clean library not clean (pid $RHT_PID): $STRAY_OUT"
        fi
        stop_render_hook_test
    elif printf '%s' "$RHT_LINE" | grep -q '^render_hook_test: dlopen libvulkan\.so\.1:'; then
        say "libvulkan.so.1 not loadable here, skipping stray-x check"
    else
        bad "render_hook_test stray-x did not start: $RHT_LINE"
    fi
fi

say "render-hook check: lld layout (p_vaddr != p_offset) reads the right bytes (#85)"
# st_value is a vaddr; it's only the file offset when the containing
# PT_LOAD has p_vaddr == p_offset, which GNU ld's layout happens to give
# and lld's does not. An untouched lld-linked library used to read as
# hooked (a CRIT false positive fed to the ban pipeline). The fixture is
# a stand-in libEGL.so.1 exporting eglSwapBuffers, linked with lld.
if ! command -v clang >/dev/null 2>&1 || ! command -v ld.lld >/dev/null 2>&1; then
    say "clang/ld.lld not available, skipping lld-layout render-hook checks"
elif ! make lld-render-lib >/dev/null 2>&1; then
    bad "clang and ld.lld are installed but test/lld/libEGL.so.1 failed to build"
else
    start_render_hook_test ./test/lld/libEGL.so.1 eglSwapBuffers 0 clean
    LLD_PID=$RHT_PID
    if [ -n "$LLD_PID" ]; then
        LLD_OUT=$(./anticheat scan --pid "$LLD_PID" --check-hooks 2>&1)
        if printf '%s' "$LLD_OUT" | grep -q "eglSwapBuffers clean"; then
            ok "untouched lld-linked library reads as clean (pid $LLD_PID)"
        else
            bad "untouched lld-linked library not clean (pid $LLD_PID): $LLD_OUT"
        fi
        stop_render_hook_test
    else
        bad "lld render_hook_test (clean) did not start: $RHT_LINE"
    fi
    start_render_hook_test ./test/lld/libEGL.so.1 eglSwapBuffers 0
    LLD_PID=$RHT_PID
    if [ -n "$LLD_PID" ]; then
        LLD_OUT=$(./anticheat scan --pid "$LLD_PID" --check-hooks 2>&1)
        if printf '%s' "$LLD_OUT" | grep -q "render hook (EGL)"; then
            ok "hooked lld-linked library correctly flagged (pid $LLD_PID)"
        else
            bad "hooked lld-linked library was NOT flagged (pid $LLD_PID): $LLD_OUT"
        fi
        stop_render_hook_test
    else
        bad "lld render_hook_test (hook) did not start: $RHT_LINE"
    fi
fi

say "render-hook check: resolves a target-namespaced path correctly (not the host's)"
# Proves load_render_reference() reads the file the target actually has
# mapped: create a private mount namespace where a *different* (empty)
# file sits at the same path the daemon would naively try to open from
# its own (host) namespace, bind-mount the real libvulkan.so.1 over that
# path -- but only inside the new namespace. A daemon that opens the raw
# path string gets the wrong (empty, unopenable) file and can only report
# "inconclusive"; one that opens /proc/<pid>/map_files/ gets the real
# library the target process actually has mapped, and reports clean. This needs `unshare --mount`, so skip gracefully if that fails
# rather than treating an unrelated environment gap as a real failure.
NS_DIR="$AC_TMPDIR/ac_mount_ns_test"
make mount-ns-test >/dev/null 2>&1
if [ -x ./test/mount_ns_probe ]; then
    rm -rf "$NS_DIR"
    mkdir -p "$NS_DIR"
    touch "$NS_DIR/libvulkan.so.1"
    NS_FIFO="$AC_TMPDIR/mount_ns.fifo"
    mkfifo "$NS_FIFO"
    setsid unshare --mount -- bash -c "
        mount --make-rprivate / &&
        mount --bind /usr/lib/libvulkan.so.1 '$NS_DIR/libvulkan.so.1' &&
        exec $PWD/test/mount_ns_probe '$NS_DIR/libvulkan.so.1'
    " >"$NS_FIFO" 2>&1 &
    NS_LINE=$(timeout 5 head -n1 "$NS_FIFO")
    rm -f "$NS_FIFO"
    NS_PID=$(printf '%s' "$NS_LINE" | sed -n 's/^READY pid=\([0-9]*\)$/\1/p')
    if [ -n "$NS_PID" ]; then
        NS_OUT=$(./anticheat scan --pid "$NS_PID" --check-hooks 2>&1)
        if printf '%s' "$NS_OUT" | grep -q "vkQueuePresentKHR clean"; then
            ok "resolved the target's real library through its own mount namespace"
        elif printf '%s' "$NS_OUT" | grep -q "could not verify"; then
            bad "fell back to the host's (wrong) view of the path instead of the target's"
        else
            bad "unexpected result (output: $NS_OUT)"
        fi
        kill "$NS_PID" 2>/dev/null
        wait "$NS_PID" 2>/dev/null
    else
        say "could not set up the test mount namespace (output: $NS_LINE), skipping"
        pkill -f "test/mount_ns_probe" 2>/dev/null
    fi
    rm -rf "$NS_DIR"
else
    say "mount-ns-test helper did not build, skipping"
fi

say "LD_PRELOAD check: negative case (victim has none set)"
PRELOAD_OUT=$(./anticheat scan --pid "$VICTIM_PID" --check-preload 2>&1)
if printf '%s' "$PRELOAD_OUT" | grep -q "LD_PRELOAD check: not set"; then
    ok "victim process correctly reports no LD_PRELOAD"
else
    bad "expected 'not set' for a process with no LD_PRELOAD (got: $PRELOAD_OUT)"
fi

say "LD_PRELOAD check: positive case (one-shot and periodic)"
# Preload libc itself -- completely inert (the dynamic linker already
# loads it regardless), just makes LD_PRELOAD non-empty in the target's
# environment so there's a real, harmless positive case to detect.
LIBC_PATH=$(ldd /bin/sh 2>/dev/null | awk '/libc\.so/{print $3; exit}')
if [ -n "$LIBC_PATH" ] && [ -e "$LIBC_PATH" ]; then
    LD_PRELOAD="$LIBC_PATH" bash -c 'sleep 300' &
    PRELOAD_PID=$!
    sleep 0.3

    PRELOAD_OUT=$(./anticheat scan --pid "$PRELOAD_PID" --check-preload 2>&1)
    if printf '%s' "$PRELOAD_OUT" | grep -qF "$LIBC_PATH"; then
        ok "one-shot check reports the LD_PRELOAD value"
    else
        bad "one-shot check did not report LD_PRELOAD=$LIBC_PATH (got: $PRELOAD_OUT)"
    fi

    if ./anticheat protect --pid "$PRELOAD_PID" >/dev/null 2>&1; then
        AC_LD_PRELOAD_CHECK_INTERVAL=2 ./anticheat start --foreground \
            >"$AC_TMPDIR/ac_preload_test.log" 2>&1 &
        PRELOAD_DAEMON_PID=$!
        sleep 4
        if grep -q "LD_PRELOAD=$LIBC_PATH" "$AC_TMPDIR/ac_preload_test.log"; then
            ok "periodic monitoring loop detected LD_PRELOAD (LOG_WARNING, not a ban-pipeline report)"
        else
            bad "periodic monitoring loop did not detect LD_PRELOAD"
        fi
        kill "$PRELOAD_DAEMON_PID" 2>/dev/null
        wait "$PRELOAD_DAEMON_PID" 2>/dev/null
        rm -f "$AC_TMPDIR/ac_preload_test.log"
    else
        bad "could not protect the LD_PRELOAD victim pid for the periodic check"
    fi

    kill "$PRELOAD_PID" 2>/dev/null
    wait "$PRELOAD_PID" 2>/dev/null
else
    say "could not resolve a real libc path, skipping LD_PRELOAD positive-case checks"
fi

say "Vulkan-layer check: negative case (victim has none set)"
VKLAYER_OUT=$(./anticheat scan --pid "$VICTIM_PID" --check-vklayers 2>&1)
if printf '%s' "$VKLAYER_OUT" | grep -q "no layer-activation environment variables set"; then
    ok "victim process correctly reports no Vulkan-layer env vars"
else
    bad "expected 'no layer-activation...' for a process with none set (got: $VKLAYER_OUT)"
fi

say "Vulkan-layer check: positive case (one-shot and periodic)"
# VK_LAYER_PATH doesn't need to point at a real layer manifest for this
# check -- it only reads the environment variable's value, it never
# invokes the Vulkan loader. /tmp always exists, so this doesn't depend
# on a Vulkan SDK being installed on the test machine.
VK_LAYER_PATH=/tmp bash -c 'sleep 300' &
VKLAYER_PID=$!
sleep 0.3

VKLAYER_OUT=$(./anticheat scan --pid "$VKLAYER_PID" --check-vklayers 2>&1)
if printf '%s' "$VKLAYER_OUT" | grep -q "VK_LAYER_PATH=/tmp"; then
    ok "one-shot check reports the VK_LAYER_PATH value"
else
    bad "one-shot check did not report VK_LAYER_PATH=/tmp (got: $VKLAYER_OUT)"
fi

if ./anticheat protect --pid "$VKLAYER_PID" >/dev/null 2>&1; then
    AC_VK_LAYER_CHECK_INTERVAL=2 ./anticheat start --foreground \
        >"$AC_TMPDIR/ac_vklayer_test.log" 2>&1 &
    VKLAYER_DAEMON_PID=$!
    sleep 4
    if grep -q "VK_LAYER_PATH=/tmp" "$AC_TMPDIR/ac_vklayer_test.log"; then
        ok "periodic monitoring loop detected VK_LAYER_PATH (LOG_WARNING, not a ban-pipeline report)"
    else
        bad "periodic monitoring loop did not detect VK_LAYER_PATH"
    fi
    kill "$VKLAYER_DAEMON_PID" 2>/dev/null
    wait "$VKLAYER_DAEMON_PID" 2>/dev/null
    rm -f "$AC_TMPDIR/ac_vklayer_test.log"
else
    bad "could not protect the VK_LAYER_PATH victim pid for the periodic check"
fi

kill "$VKLAYER_PID" 2>/dev/null
wait "$VKLAYER_PID" 2>/dev/null

say "implicit Vulkan-layer manifest check: negative, positive, disable_environment, periodic growth"
# Needs a real non-root user to place a manifest under and run a victim
# as (getpwuid() resolution is the whole point of this check -- root's
# own $HOME wouldn't exercise it). $SUDO_USER is how test.sh, itself run
# via sudo, knows who that is without hardcoding a username.
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    IMPLICIT_HOME=$(getent passwd "$SUDO_USER" | cut -d: -f6)
else
    IMPLICIT_HOME=""
fi
if [ -n "$IMPLICIT_HOME" ] && [ -d "$IMPLICIT_HOME" ]; then
    IMPLICIT_DIR="$IMPLICIT_HOME/.local/share/vulkan/implicit_layer.d"
    IMPLICIT_DIR_PRE_EXISTED=0
    [ -d "$IMPLICIT_DIR" ] && IMPLICIT_DIR_PRE_EXISTED=1
    mkdir -p "$IMPLICIT_DIR"
    MANIFEST="$IMPLICIT_DIR/ac_test_layer_$$.json"

    sudo -u "$SUDO_USER" bash -c 'sleep 300' &
    IMPLICIT_SUDO_PID=$!
    sleep 0.3
    # sudo forks a monitor process and runs the command in a child with
    # the target uid; $! is the monitor (still root), not the real
    # unprivileged victim -- pgrep -P finds that actual child.
    IMPLICIT_VPID=$(pgrep -P "$IMPLICIT_SUDO_PID" -f "sleep 300")

    if [ -n "$IMPLICIT_VPID" ]; then
        NEG_OUT=$(./anticheat scan --pid "$IMPLICIT_VPID" --check-implicit-layers 2>&1)
        if printf '%s' "$NEG_OUT" | grep -q "ac_test_layer_$$\|VK_LAYER_AC_TEST_$$"; then
            bad "test layer unexpectedly reported before the manifest was written"
        else
            ok "victim process does not report the not-yet-written test layer"
        fi

        cat > "$MANIFEST" <<MANIFESTEOF
{
    "file_format_version": "1.0.0",
    "layer": {
        "name": "VK_LAYER_AC_TEST_$$",
        "type": "GLOBAL",
        "library_path": "/tmp/ac-test-does-not-exist-$$.so",
        "api_version": "1.2.135",
        "implementation_version": "1",
        "description": "hypranticheat test.sh coverage for implicit-layer detection",
        "disable_environment": {
            "AC_TEST_DISABLE_LAYER_$$": "1"
        }
    }
}
MANIFESTEOF
        POS_OUT=$(./anticheat scan --pid "$IMPLICIT_VPID" --check-implicit-layers 2>&1)
        if printf '%s' "$POS_OUT" | grep -q "VK_LAYER_AC_TEST_$$" && \
            printf '%s' "$POS_OUT" | grep -q "not in the known-overlay allowlist"; then
            ok "one-shot check detects the new manifest and flags it as unrecognized"
        else
            bad "one-shot check did not detect/flag the test manifest (got: $POS_OUT)"
        fi
        kill "$IMPLICIT_SUDO_PID" "$IMPLICIT_VPID" 2>/dev/null

        sudo -u "$SUDO_USER" env "AC_TEST_DISABLE_LAYER_$$=1" bash -c 'sleep 300' &
        IMPLICIT_SUDO_PID2=$!
        sleep 0.3
        IMPLICIT_VPID2=$(pgrep -P "$IMPLICIT_SUDO_PID2" -f "sleep 300")
        if [ -n "$IMPLICIT_VPID2" ]; then
            DIS_OUT=$(./anticheat scan --pid "$IMPLICIT_VPID2" --check-implicit-layers 2>&1)
            if printf '%s' "$DIS_OUT" | grep -q "VK_LAYER_AC_TEST_$$"; then
                bad "layer still reported active with its disable_environment var set"
            else
                ok "disable_environment correctly suppresses the layer for this process"
            fi
            kill "$IMPLICIT_SUDO_PID2" "$IMPLICIT_VPID2" 2>/dev/null
        else
            bad "could not resolve the disable_environment victim's real pid"
        fi

        rm -f "$MANIFEST"
        sudo -u "$SUDO_USER" bash -c 'sleep 300' &
        IMPLICIT_SUDO_PID3=$!
        sleep 0.3
        IMPLICIT_VPID3=$(pgrep -P "$IMPLICIT_SUDO_PID3" -f "sleep 300")
        if [ -n "$IMPLICIT_VPID3" ] && ./anticheat protect --pid "$IMPLICIT_VPID3" >/dev/null 2>&1; then
            AC_IMPLICIT_LAYER_CHECK_INTERVAL=2 ./anticheat start --foreground \
                >"$AC_TMPDIR/ac_implicit_test.log" 2>&1 &
            IMPLICIT_DAEMON_PID=$!
            sleep 3
            if grep -q "unrecognized implicit Vulkan" "$AC_TMPDIR/ac_implicit_test.log"; then
                bad "periodic check warned before the layer was even present (bad baseline)"
            else
                ok "periodic check established a silent baseline with no layer present"
            fi
            cat > "$MANIFEST" <<MANIFESTEOF2
{
    "file_format_version": "1.0.0",
    "layer": {
        "name": "VK_LAYER_AC_TEST_$$",
        "type": "GLOBAL",
        "library_path": "/tmp/ac-test-does-not-exist-$$.so"
    }
}
MANIFESTEOF2
            sleep 5
            if grep -q "unrecognized implicit Vulkan.*VK_LAYER_AC_TEST_$$" "$AC_TMPDIR/ac_implicit_test.log"; then
                ok "periodic check detected the layer appearing mid-session"
            else
                bad "periodic check did not detect the layer appearing mid-session"
            fi
            kill "$IMPLICIT_DAEMON_PID" 2>/dev/null
            wait "$IMPLICIT_DAEMON_PID" 2>/dev/null
            rm -f "$AC_TMPDIR/ac_implicit_test.log"
        else
            bad "could not protect the periodic-growth victim pid"
        fi
        kill "$IMPLICIT_SUDO_PID3" "$IMPLICIT_VPID3" 2>/dev/null
    else
        bad "could not resolve the real (non-sudo-monitor) victim pid"
        kill "$IMPLICIT_SUDO_PID" 2>/dev/null
    fi

    rm -f "$MANIFEST"
    if [ "$IMPLICIT_DIR_PRE_EXISTED" -eq 0 ]; then
        rmdir "$IMPLICIT_DIR" 2>/dev/null
    fi
else
    say "no real non-root \$SUDO_USER with a resolvable home directory, skipping implicit-layer checks"
fi

say "memory integrity baseline"
if ./anticheat scan --pid "$VICTIM_PID" --hash --save >/dev/null 2>&1; then
    ok "baseline saved"
else
    bad "baseline save"
fi
if ./anticheat scan --pid "$VICTIM_PID" --hash --check >/dev/null 2>&1; then
    ok "baseline verified"
else
    bad "baseline check"
fi

say "automatic baseline re-check (daemon should detect tampering)"
BLDIR="/var/lib/anticheat/baselines"
if [ -d "$BLDIR" ]; then
    for f in "$BLDIR"/*.txt; do
        [ -f "$f" ] || continue
        sed -i 's/[0-9a-f]\{64\}$/deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef/' "$f"
    done
fi

# Start the report-pipeline server so this same tampering detection also
# proves the daemon's ac_report() reaches a live server correctly -- HTTP
# request framing and JSON body can't be verified by reading the code, only
# by actually running it end to end.
REPORT_PORT=18799
REPORT_KEY="test-report-key-$$"
ADMIN_KEY="test-admin-key-$$"
REPORT_DB="$AC_TMPDIR/ac_report_test.db"
AC_SERVER_REPORT_KEY="$REPORT_KEY" AC_SERVER_ADMIN_KEY="$ADMIN_KEY" \
    python3 server/ac_server.py --host 127.0.0.1 --port "$REPORT_PORT" --db "$REPORT_DB" \
    >"$AC_TMPDIR/ac_report_server.log" 2>&1 &
REPORT_SERVER_PID=$!
REPORT_SERVER_READY=0
for _ in $(seq 1 50); do
    if curl -s "http://127.0.0.1:$REPORT_PORT/banned/x" \
        -H "Authorization: Bearer $ADMIN_KEY" 2>/dev/null | grep -q '"banned"'; then
        REPORT_SERVER_READY=1
        break
    fi
    sleep 0.1
done
[ "$REPORT_SERVER_READY" -eq 1 ] || bad "report server never became ready on port $REPORT_PORT"

AC_BASELINE_CHECK_INTERVAL=2 AC_REPORT_URL="127.0.0.1:$REPORT_PORT" AC_REPORT_KEY="$REPORT_KEY" \
    ./anticheat start --foreground >"$AC_TMPDIR/ac_baseline_test.log" 2>&1 &
DAEMON_PID=$!
sleep 4
if grep -q "differs from saved baseline" "$AC_TMPDIR/ac_baseline_test.log"; then
    ok "periodic baseline check detected tampering"
else
    bad "periodic baseline check did not detect tampering"
fi
kill "$DAEMON_PID" 2>/dev/null
wait "$DAEMON_PID" 2>/dev/null

# Mirrors ac_report_client_id()'s own fallback logic exactly: a
# present-but-empty /etc/machine-id (common on freshly-provisioned
# containers/CI images before systemd-firstboot runs) must also fall
# back to the hostname, not just a missing file -- `cat ... || hostname`
# alone doesn't trigger on empty-but-successful output.
MACHINE_ID=$(cat /etc/machine-id 2>/dev/null)
[ -n "$MACHINE_ID" ] || MACHINE_ID=$(hostname)
REPORT_OUT=$(curl -s "http://127.0.0.1:$REPORT_PORT/reports/$MACHINE_ID" \
    -H "Authorization: Bearer $ADMIN_KEY")
if printf '%s' "$REPORT_OUT" | grep -q "differs from saved baseline"; then
    ok "ban-pipeline server received the report over real HTTP"
else
    bad "ban-pipeline server did not receive the report (got: $REPORT_OUT)"
fi
kill "$REPORT_SERVER_PID" 2>/dev/null
wait "$REPORT_SERVER_PID" 2>/dev/null
rm -f "$REPORT_DB" "$REPORT_DB-wal" "$REPORT_DB-shm" "$AC_TMPDIR/ac_report_server.log"
DAEMON_PID=""
rm -f "$AC_TMPDIR/ac_baseline_test.log"
# The corruption above (sed -i ... deadbeef...) hits every saved baseline
# in $BLDIR, not just VICTIM_PID's -- and baselines are keyed by file path,
# not by pid, so a common shared library (libc.so.6, ld-linux...) stays
# corrupted for any process protected afterward that also maps it, not
# just VICTIM_PID. Nothing downstream in this suite needs these restored
# (only VICTIM_PID's own --hash --save/--check pair, already exercised
# above), so clear them rather than leave a landmine for later tests --
# check_baselines_periodic() already treats "no baseline file" as
# "nothing to check," not an error (anticheat_daemon.c: "nothing saved
# for this file -- nothing to check").
[ -d "$BLDIR" ] && rm -f "$BLDIR"/*.txt

say "JIT allowlist: --jit downgrades anon-exec growth so it's still logged but not auto-reported"
# Two throwaway processes, both grow one new anonymous-executable mapping
# on command (the same observable signal a JIT or injected shellcode
# produces -- see test/anon_exec_test.c). One is protected plainly, the
# other with --jit. Proves the actual end-to-end behavior difference:
# both log the growth, but only the non-allowlisted one reaches the
# ban-pipeline server -- not just that the code paths differ, but that a
# real report is/isn't sent over real HTTP.
make anon-exec-test >/dev/null 2>&1

FIFO1="$AC_TMPDIR/anon_exec1.fifo"; mkfifo "$FIFO1"
setsid ./test/anon_exec_test >"$FIFO1" 2>&1 &
AE1_LINE=$(timeout 5 head -n1 "$FIFO1"); rm -f "$FIFO1"
AE1_PID=$(printf '%s' "$AE1_LINE" | sed -n 's/^READY pid=\([0-9]*\)$/\1/p')

FIFO2="$AC_TMPDIR/anon_exec2.fifo"; mkfifo "$FIFO2"
setsid ./test/anon_exec_test >"$FIFO2" 2>&1 &
AE2_LINE=$(timeout 5 head -n1 "$FIFO2"); rm -f "$FIFO2"
AE2_PID=$(printf '%s' "$AE2_LINE" | sed -n 's/^READY pid=\([0-9]*\)$/\1/p')

if [ -n "$AE1_PID" ] && [ -n "$AE2_PID" ]; then
    ./anticheat protect --pid "$AE1_PID" >/dev/null
    ./anticheat protect --pid "$AE2_PID" --jit >/dev/null

    JIT_REPORT_PORT=18800
    JIT_REPORT_KEY="test-jit-report-key-$$"
    JIT_ADMIN_KEY="test-jit-admin-key-$$"
    JIT_REPORT_DB="$AC_TMPDIR/ac_jit_report_test.db"
    AC_SERVER_REPORT_KEY="$JIT_REPORT_KEY" AC_SERVER_ADMIN_KEY="$JIT_ADMIN_KEY" \
        python3 server/ac_server.py --host 127.0.0.1 --port "$JIT_REPORT_PORT" --db "$JIT_REPORT_DB" \
        >"$AC_TMPDIR/ac_jit_report_server.log" 2>&1 &
    JIT_REPORT_SERVER_PID=$!
    JIT_SERVER_READY=0
    for _ in $(seq 1 50); do
        if curl -s "http://127.0.0.1:$JIT_REPORT_PORT/banned/x" \
            -H "Authorization: Bearer $JIT_ADMIN_KEY" 2>/dev/null | grep -q '"banned"'; then
            JIT_SERVER_READY=1
            break
        fi
        sleep 0.1
    done
    [ "$JIT_SERVER_READY" -eq 1 ] || bad "JIT-test report server never became ready on port $JIT_REPORT_PORT"

    AC_SCAN_CHECK_INTERVAL=2 AC_REPORT_URL="127.0.0.1:$JIT_REPORT_PORT" AC_REPORT_KEY="$JIT_REPORT_KEY" \
        ./anticheat start --foreground >"$AC_TMPDIR/ac_jit_test.log" 2>&1 &
    JIT_DAEMON_PID=$!
    sleep 3    # let the first scan cycle establish both pids' anon-exec baseline
    kill -USR1 "$AE1_PID" "$AE2_PID"
    sleep 3    # let the next scan cycle observe the growth

    if grep -q "pid $AE1_PID .*possible code injection" "$AC_TMPDIR/ac_jit_test.log"; then
        ok "non-allowlisted process's growth logged at CRITICAL"
    else
        bad "non-allowlisted process's growth was not logged as expected"
    fi
    if grep -q "pid $AE2_PID .*expected for a JIT-marked process" "$AC_TMPDIR/ac_jit_test.log"; then
        ok "allowlisted process's growth logged at WARNING, not CRITICAL"
    else
        bad "allowlisted process's growth was not logged as expected"
    fi

    kill "$JIT_DAEMON_PID" 2>/dev/null
    wait "$JIT_DAEMON_PID" 2>/dev/null

    JIT_MACHINE_ID=$(cat /etc/machine-id 2>/dev/null)
    [ -n "$JIT_MACHINE_ID" ] || JIT_MACHINE_ID=$(hostname)
    JIT_REPORT_OUT=$(curl -s "http://127.0.0.1:$JIT_REPORT_PORT/reports/$JIT_MACHINE_ID" \
        -H "Authorization: Bearer $JIT_ADMIN_KEY")
    # Match the anon-exec-specific phrase plus "pid N (", not just "pid N"
    # -- the JSON blob can carry other, unrelated report types (baseline
    # tamper, RWX, ...) for the same pid, and a bare pid substring can also
    # coincidentally match inside an unrelated numeric field (timestamps).
    if printf '%s' "$JIT_REPORT_OUT" | grep -q "pid $AE1_PID (.*new anonymous executable"; then
        ok "non-allowlisted process's growth reached the ban-pipeline server"
    else
        bad "non-allowlisted process's growth did NOT reach the ban-pipeline server (got: $JIT_REPORT_OUT)"
    fi
    if printf '%s' "$JIT_REPORT_OUT" | grep -q "pid $AE2_PID (.*new anonymous executable"; then
        bad "allowlisted process's growth reached the ban-pipeline server (should have been suppressed; got: $JIT_REPORT_OUT)"
    else
        ok "allowlisted process's growth correctly did NOT reach the ban-pipeline server"
    fi

    kill "$JIT_REPORT_SERVER_PID" 2>/dev/null
    wait "$JIT_REPORT_SERVER_PID" 2>/dev/null
    rm -f "$JIT_REPORT_DB" "$JIT_REPORT_DB-wal" "$JIT_REPORT_DB-shm" \
        "$AC_TMPDIR/ac_jit_report_server.log" "$AC_TMPDIR/ac_jit_test.log"
else
    bad "anon_exec_test harness(es) did not report READY (got: '$AE1_LINE' / '$AE2_LINE')"
    # A pid that never got captured (empty/timed-out READY line) can't be
    # killed by pid below -- catch it by binary path instead, or a slow
    # (not dead) harness leaks as an orphan for the rest of the run.
    pkill -f "test/anon_exec_test" 2>/dev/null
fi
kill "$AE1_PID" "$AE2_PID" 2>/dev/null
wait "$AE1_PID" "$AE2_PID" 2>/dev/null

say "protect/unprotect --starttime: a pid that is another process now is refused (#36)"
# Field 22, counted after the comm field, which may hold spaces.
VICTIM_START=$(sed 's/.*) //' "/proc/$VICTIM_PID/stat" | cut -d' ' -f20)
if ./anticheat unprotect --pid "$VICTIM_PID" --starttime "$((VICTIM_START + 1))" >/dev/null 2>&1; then
    bad "unprotect accepted the wrong start time"
elif ./anticheat list | grep -qw -- "$VICTIM_PID"; then
    ok "unprotect refused the wrong start time"
else
    bad "unprotect failed on the wrong start time, but dropped the protection"
fi
if ./anticheat protect --pid "$VICTIM_PID" --starttime "$((VICTIM_START + 1))" >/dev/null 2>&1; then
    bad "protect accepted the wrong start time"
else
    ok "protect refused the wrong start time"
fi
if ./anticheat protect --pid "$VICTIM_PID" --starttime "$VICTIM_START" >/dev/null; then
    ok "protect accepted the right start time"
else
    bad "protect refused the right start time ($VICTIM_START)"
fi

say "unprotect + cleanup"
if ./anticheat unprotect --pid "$VICTIM_PID" >/dev/null; then ok "unprotected"; else bad "unprotect"; fi
[ -n "$CHILD_PID" ] && kill "$CHILD_PID" 2>/dev/null

say "locking the module (rmmod must fail while locked)"
if ./anticheat lock >/dev/null; then ok "locked"; else bad "lock"; fi
if rmmod anticheat 2>/dev/null; then bad "rmmod succeeded while locked"; else ok "rmmod correctly refused"; fi
if ./anticheat unlock >/dev/null; then ok "unlocked"; else bad "unlock"; fi

say "self-protection: daemon should register its own pid"
./anticheat start --foreground >"$AC_TMPDIR/ac_daemon.log" 2>&1 &
DAEMON_PID=$!
sleep 1
if ./anticheat list | grep -qw -- "$DAEMON_PID"; then
    ok "daemon self-protected (pid $DAEMON_PID)"
else
    bad "daemon did not appear in protected list"
fi
timeout 3 strace -p "$DAEMON_PID" -e trace=none >/dev/null 2>&1
rc=$?
if [ "$rc" -ne 0 ] && [ "$rc" -ne 124 ]; then
    ok "ptrace attach to daemon itself denied (rc=$rc)"
else
    bad "ptrace attach to daemon not denied (rc=$rc; 124 = hung attached)"
fi
kill "$DAEMON_PID" 2>/dev/null
wait "$DAEMON_PID" 2>/dev/null
DAEMON_PID=""

say "unloading"
if rmmod anticheat; then ok "module unloaded"; else bad "rmmod"; fi

echo
if [ "$FAILED" -eq 0 ]; then
    printf '\033[1;32mALL TESTS PASSED\033[0m\n'
else
    printf '\033[1;31mSOME TESTS FAILED\033[0m\n'
fi
exit "$FAILED"
