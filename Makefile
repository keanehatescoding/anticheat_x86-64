# kernel-anticheat: kernel module + userspace daemon
#
#   make            build both
#   make module     build anticheat.ko only
#   make daemon     build the userspace binary only
#   make clean
#   sudo make install         (binary -> /usr/local/sbin, module -> /lib/modules/.../extra)
#   sudo make uninstall
#   make install-deck         (SteamOS / immutable distros — see below)
#   make uninstall-deck
#
# Kernel module build requires linux headers for the running kernel:
#   /lib/modules/$(uname -r)/build
#
# For a distro with automatic kernel-update rebuilds and Secure Boot signing,
# use DKMS instead of `make install` — see scripts/dkms-install.sh.
#
# `install`/`uninstall` write to /usr/local and /lib/modules, which is fine
# on a normal distro but is read-only (or wiped on the next OTA update) on
# SteamOS and other immutable/atomic-image systems. `install-deck` instead
# stages everything under a user-writable directory and loads the module
# with plain `insmod` (which only needs a valid .ko for the running kernel,
# unlike `modprobe`, which needs /lib/modules to be writable and depmod'd).
# This does NOT survive a kernel update by itself — rebuild and reload after
# one, since DKMS's auto-rebuild-on-kernel-postinst hook assumes a distro
# where /lib/modules is writable.

KVER ?= $(shell uname -r)
KDIR ?= /lib/modules/$(KVER)/build
PWD  := $(shell pwd)
CC   ?= gcc
CFLAGS ?= -O2 -Wall -Wextra -D_FORTIFY_SOURCE=2 -fstack-protector-strong
LDFLAGS ?= -Wl,-z,relro,-z,now
DECK_PREFIX ?= $(HOME)/.local/share/anticheat

# If the running kernel was built with clang/LLVM, build the module with
# the same toolchain (Kbuild flags are not compatible with gcc).
# Prefer $(KDIR)/.config (authoritative); some minimal/embedded
# headers packages omit it or ship it unreadable, in which case grep
# quietly fails and the old single-check logic silently defaulted to gcc
# -- surfacing later as an opaque `Invalid module format` at insmod time.
# /proc/version is only a fallback for the running kernel itself: for a
# different target (KDIR override) the host's version string says nothing
# about the target, so warn and require an explicit LLVM=1/CC=... instead.
# CONFIG_CC_IS_CLANG covers only the C compiler -- a kernel can pair clang
# with GNU as/ld, where full LLVM=1 (llvm-as/ld) would pick the wrong
# binutils -- so select LLVM=1 only for a fully-LLVM target (CC+AS+LD all
# LLVM) and pass CC=clang alone for a mixed toolchain. The /proc/version
# fallback is compiler-only too (it names the CC, never AS/LD), so it also
# selects CC=clang only; pass LLVM=1 explicitly for a known full-LLVM
# target. Explicit LLVM=/CC= on the command line or environment always
# wins over auto-detection.
AC_KCONFIG_READABLE := $(shell test -r $(KDIR)/.config && echo 1 || echo 0)
AC_CC_CLANG := $(shell grep -q '^CONFIG_CC_IS_CLANG=y' $(KDIR)/.config 2>/dev/null && echo 1 || echo 0)
AC_AS_LLVM := $(shell grep -q '^CONFIG_AS_IS_LLVM=y' $(KDIR)/.config 2>/dev/null && echo 1 || echo 0)
AC_LD_LLD := $(shell grep -q '^CONFIG_LD_IS_LLD=y' $(KDIR)/.config 2>/dev/null && echo 1 || echo 0)
AC_PROC_CLANG := $(shell grep -q 'clang version' /proc/version 2>/dev/null && echo 1 || echo 0)
AC_RUNNING_KDIR := /lib/modules/$(shell uname -r)/build
AC_IS_RUNNING := $(shell test "$(KDIR)" = "$(AC_RUNNING_KDIR)" && echo 1 || echo 0)
# An explicit CC=... (command line or environment) is authoritative: skip
# LLVM auto-detection entirely so CC=gcc can never end up paired with
# LLVM binutils, and forward it as a Kbuild command-line variable (an
# environment-only CC would be inheritable but overridable inside Kbuild).
AC_CC_EXPLICIT := $(if $(filter command\ line environment,$(origin CC)),1,0)
ifeq ($(origin LLVM),undefined)
ifeq ($(AC_CC_EXPLICIT),0)
ifeq ($(AC_CC_CLANG),1)
ifeq ($(AC_AS_LLVM),1)
ifeq ($(AC_LD_LLD),1)
LLVM := 1
else
AC_KBUILD_CC := clang
endif
else
AC_KBUILD_CC := clang
endif
else ifeq ($(AC_KCONFIG_READABLE),0)
ifeq ($(AC_IS_RUNNING),1)
ifeq ($(AC_PROC_CLANG),1)
AC_KBUILD_CC := clang
else
$(warning $(KDIR)/.config not readable and /proc/version does not mention clang -- defaulting to gcc; if the running kernel was built with clang, the module may fail to load with 'Invalid module format')
endif
else
$(warning $(KDIR)/.config not readable and KDIR does not target the running kernel ($(AC_RUNNING_KDIR)) -- cannot infer the target toolchain from host /proc/version; pass LLVM=1 (full LLVM) or CC=clang (mixed clang/GNU) explicitly if the target kernel was built with clang)
endif
endif
endif
endif
# Effective CC for the recursive Kbuild call: explicit user CC wins,
# otherwise the mixed-toolchain fallback (if any). Passed as a command-line
# variable so Kbuild cannot override it.
AC_MODULE_CC := $(if $(filter 1,$(AC_CC_EXPLICIT)),$(CC),$(AC_KBUILD_CC))

obj-m += anticheat.o
anticheat-objs := src/anticheat_module.o src/sha256.o

all: module daemon

module:
	$(MAKE) -C $(KDIR) M=$(PWD) LLVM=$(LLVM) $(if $(AC_MODULE_CC),CC="$(AC_MODULE_CC)") modules

daemon: src/anticheat_daemon.c src/sha256.c src/sha256.h src/anticheat.h src/ac_open.c src/ac_open.h src/ac_worker.c src/ac_worker.h src/ac_posture.c src/ac_posture.h
	$(CC) $(CFLAGS) -o anticheat src/anticheat_daemon.c src/sha256.c src/ac_open.c src/ac_worker.c src/ac_posture.c $(LDFLAGS) -pie

mock: test/libmock_anticheat.so

test/libmock_anticheat.so: test/mock_anticheat.c src/anticheat.h
	$(CC) $(CFLAGS) -fPIC -shared -o $@ $< -ldl $(LDFLAGS)

# real (non-mock) live test helper: proves ac_ioctl() rechecks
# CAP_SYS_ADMIN by opening /dev/anticheat as root, dropping privileges,
# and confirming the ioctl is rejected. Needs the module loaded and root
# to run -- see test.sh.
priv-drop-test: test/priv_drop_test

test/priv_drop_test: test/priv_drop_test.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# render-hook live test helper: self-hooks vkQueuePresentKHR in its own
# process (harmless -- the patched bytes are never called) so `scan
# --check-hooks` has a real, known-tampered target to detect. Needs root
# to run the scan against it (uses the device) -- see test.sh.
render-hook-test: test/render_hook_test

test/render_hook_test: test/render_hook_test.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< -ldl $(LDFLAGS)

# lld-linked stand-in for libEGL.so.1 (#85): lld lays the executable
# PT_LOAD out at p_vaddr != p_offset, which the render-hook check has to
# translate through rather than treat st_value as a file offset. Needs
# clang + ld.lld; test.sh skips the fixture's checks if it can't build.
# Output keeps the real soname as its basename so the check matches it.
lld-render-lib: test/lld/libEGL.so.1

test/lld/libEGL.so.1: test/lld_render_lib.c
	@mkdir -p test/lld
	clang -O2 -fPIC -shared -fuse-ld=lld -Wl,-soname,libEGL.so.1 -o $@ $<

# mount-namespace live test helper: dlopen()s an explicit path inside a
# private mount namespace test.sh sets up, so the render-hook check's
# /proc/<pid>/root/ resolution can be proven against a real target whose
# view of a path differs from the host's. Needs root (mount namespaces,
# the module) -- see test.sh.
mount-ns-test: test/mount_ns_probe

test/mount_ns_probe: test/mount_ns_probe.c
	$(CC) $(CFLAGS) -o $@ $< -ldl $(LDFLAGS)

# anon-exec/JIT-allowlist live test helper: on SIGUSR1, maps one new
# anonymous executable page in itself (the same signal a JIT or injected
# shellcode produces) so the --jit allowlist's severity-downgrade path
# can be proven against a real, controllable growth event. Needs root to
# run the scan against it -- see test.sh.
anon-exec-test: test/anon_exec_test

test/anon_exec_test: test/anon_exec_test.c
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# thread-exit-migration live test helper: single leader thread + one
# worker, protected by the leader's tid, then the leader alone exits via
# pthread_exit() while the worker keeps running -- exercises
# ac_exit_pre()'s registry-migration path (ac_replace_prot_task()). Needs
# root and the module loaded -- see test.sh.
thread-exit-migration-test: test/thread_exit_migration_test

test/thread_exit_migration_test: test/thread_exit_migration_test.c src/anticheat.h
	$(CC) $(CFLAGS) -pthread -o $@ $< $(LDFLAGS)

# thread-spawn-after-protect live test helper: a pthread_create() by an
# already-protected thread must not get its own registry slot -- exercises
# ac_clone_ret()'s CLONE_THREAD dedup (guards against duplicate registry
# entries / AC_PROT_MAX exhaustion). Needs root and the module loaded --
# see test.sh.
thread-spawn-after-protect-test: test/thread_spawn_after_protect_test

test/thread_spawn_after_protect_test: test/thread_spawn_after_protect_test.c src/anticheat.h
	$(CC) $(CFLAGS) -pthread -o $@ $< $(LDFLAGS)

# clone-vm-exec live test helper: a CLONE_VM child (plain, +CLONE_PARENT,
# or +CLONE_VFORK; never CLONE_THREAD) shares the protected parent's live
# mm, then execs -- the rekey must keep the parent's entry while it is
# still running in that mm (#83).
# Needs root and the module loaded -- see test.sh.
clone-vm-exec-test: test/clone_vm_exec_test

test/clone_vm_exec_test: test/clone_vm_exec_test.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# process_vm denial test: proves process_vm_readv/writev against a
# protected victim are rewritten to -ESRCH and emit AC_EV_PROCESS_VM,
# and with ac_policy 0x1 / AC_MOCK_ATTACK=1 the attacker is SIGKILLed.
# Runs both natively and (on x86-64) via int $0x80 compat numbers when
# available -- see test/process_vm_test.c.
process-vm-test: test/process_vm_test

test/process_vm_test: test/process_vm_test.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# ioctl fuzz harness: hammers every AC_IOCTL_* with malformed sizes,
# boundary values, and null/wild/unmapped pointers -- the actual attack
# surface any local process holding an open fd can reach. Against the
# mock this only proves the harness itself doesn't crash (see its own
# header comment); the real run is against a loaded module, as root,
# watching dmesg -- see README's "ioctl fuzzing" section.
ioctl-fuzz: test/ioctl_fuzz

test/ioctl_fuzz: test/ioctl_fuzz.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# baseline-file unit test (#51): pulls anticheat_daemon.c in directly (no
# kernel/mock scan involved -- baseline_save_record()/baseline_load_records()/
# baseline_find_record() are pure file I/O) and proves a second (inode,
# offset) segment saved to the same path's baseline file doesn't clobber
# the first, and (#86) that a baselined mapping split with madvise() is
# still verified as one run -- patched-then-split is a mismatch, a hole
# in the baselined range is unverifiable/CRIT. See test/baseline_test.c.
# ac_open_regular() openat2 hardening unit test (#96)
ac-open-regular-test: test/ac_open_regular_test
	./test/ac_open_regular_test

test/ac_open_regular_test: test/ac_open_regular_test.c src/ac_open.c src/ac_open.h
	$(CC) $(CFLAGS) -o $@ test/ac_open_regular_test.c src/ac_open.c $(LDFLAGS)

# REAL-KERNEL no-mock smoke test (#96 PR1b, #82); NOT in `make ci`.
# PRECONDITION ptrace for /proc/<pid>/mem; see test header (Yama ptrace_scope=1, CAP_SYS_PTRACE in prod); `make real-test`.
real-test: test/ac_open_proc_regular_real
	./test/ac_open_proc_regular_real --self-fork

test/ac_open_proc_regular_real: test/ac_open_proc_regular_real.c src/ac_open.c src/ac_open.h
	$(CC) $(CFLAGS) -o $@ test/ac_open_proc_regular_real.c src/ac_open.c $(LDFLAGS)

baseline-test: test/baseline_test
	./test/baseline_test

# The posture report's conditions, against fake sysfs/procfs trees (#132).
posture-test: test/posture_test
	./test/posture_test

test/posture_test: test/posture_test.c src/ac_posture.c src/ac_posture.h
	$(CC) $(CFLAGS) -o $@ test/posture_test.c src/ac_posture.c $(LDFLAGS)

test/baseline_test: test/baseline_test.c src/anticheat_daemon.c src/sha256.c src/sha256.h src/anticheat.h src/ac_open.c src/ac_open.h src/ac_worker.c src/ac_worker.h src/ac_posture.c src/ac_posture.h
	$(CC) $(CFLAGS) -o $@ test/baseline_test.c src/sha256.c src/ac_open.c src/ac_worker.c src/ac_posture.c $(LDFLAGS)

# ac_report() HTTP status-line parsing unit test (#57): pulls
# anticheat_daemon.c in directly and proves ac_http_status_code() decides
# success/failure from the status line only, not a substring match on the
# raw response, and rejects a malformed status code (e.g. a leading sign).
# See test/ac_report_status_test.c.
ac-report-status-test: test/ac_report_status_test
	./test/ac_report_status_test

test/ac_report_status_test: test/ac_report_status_test.c src/anticheat_daemon.c src/sha256.c src/sha256.h src/anticheat.h src/ac_open.c src/ac_open.h src/ac_worker.c src/ac_worker.h src/ac_posture.c src/ac_posture.h
	$(CC) $(CFLAGS) -o $@ test/ac_report_status_test.c src/sha256.c src/ac_open.c src/ac_worker.c src/ac_posture.c $(LDFLAGS)

# ac_report() AC_REPORT_URL parsing unit test (#67): pulls
# anticheat_daemon.c in directly and proves ac_report_parse_url() accepts
# both the existing "host:port" TCP form and the new "unix:///path"
# AF_UNIX form, and rejects a malformed/oversized one. See
# test/ac_report_url_test.c; the real AF_UNIX connect()/send()/recv()
# path this feeds is exercised against a real server in
# server/test_server.sh's --unix-socket block instead.
ac-report-url-test: test/ac_report_url_test
	./test/ac_report_url_test

test/ac_report_url_test: test/ac_report_url_test.c src/anticheat_daemon.c src/sha256.c src/sha256.h src/anticheat.h src/ac_open.c src/ac_open.h src/ac_worker.c src/ac_worker.h src/ac_posture.c src/ac_posture.h
	$(CC) $(CFLAGS) -o $@ test/ac_report_url_test.c src/sha256.c src/ac_open.c src/ac_worker.c src/ac_posture.c $(LDFLAGS)

# daemon robustness unit test (#29): pulls anticheat_daemon.c in directly
# and proves format_event_time() never crashes on an out-of-range kernel
# timestamp (falls back to raw epoch seconds when localtime() returns
# NULL) and waitpid_timeout() reaps an exited child at once while giving
# up with ETIMEDOUT -- instead of hanging forever -- on an unreapable
# (SIGSTOPped, standing in for D-state) child. Children given up on are
# tracked and reaped by a later sweep (a full stale table refuses the
# next fork with EAGAIN), and an LD_PRELOAD fault-injection rerun proves
# the EINTR-retry branch executes instead of merely assuming a timer
# signal landed in waitpid(). See test/daemon_robustness_test.c and
# test/waitpid_eintr_fault.c.
daemon-robustness-test: test/daemon_robustness_test test/libwaitpid_eintr_fault.so
	./test/daemon_robustness_test
	AC_WAITPID_FAULT_TEST=1 LD_PRELOAD=./test/libwaitpid_eintr_fault.so ./test/daemon_robustness_test

test/daemon_robustness_test: test/daemon_robustness_test.c src/anticheat_daemon.c src/sha256.c src/sha256.h src/anticheat.h src/ac_open.c src/ac_open.h src/ac_worker.c src/ac_worker.h src/ac_posture.c src/ac_posture.h
	$(CC) $(CFLAGS) -o $@ test/daemon_robustness_test.c src/sha256.c src/ac_open.c src/ac_worker.c src/ac_posture.c -ldl $(LDFLAGS)

test/libwaitpid_eintr_fault.so: test/waitpid_eintr_fault.c
	$(CC) $(CFLAGS) -shared -fPIC -o $@ test/waitpid_eintr_fault.c -ldl

# #34 privsep real-privilege test: proves the sandboxed Vulkan JSON
# worker (uid/gid drop, capability clearing, no_new_privs, seccomp,
# fexecve) with real privileges -- blocked-worker /proc status,
# SIGSYS canaries, hung-worker self-kill, and round-trip equivalence
# with monolithic parsing. Must run as root (sudo/pkexec); NOT in
# `make ci` (the unprivileged mock suite runs monolithic instead).
vklayer-privsep-test: test/vklayer_privsep_test
	sudo ./test/vklayer_privsep_test

test/vklayer_privsep_test: test/vklayer_privsep_test.c src/anticheat_daemon.c src/sha256.c src/sha256.h src/anticheat.h src/ac_open.c src/ac_open.h src/ac_worker.c src/ac_worker.h src/ac_posture.c src/ac_posture.h
	$(CC) $(CFLAGS) -o $@ test/vklayer_privsep_test.c src/sha256.c src/ac_open.c src/ac_worker.c src/ac_posture.c -ldl $(LDFLAGS)

# Parser fuzz harnesses (#34 follow-up): libFuzzer + ASan + UBSan over the
# three parsers that consume attacker-influenced bytes inside the
# privileged core -- Vulkan manifest JSON extraction (monolithic and
# worker paths), environ parsing, and ELF symbol lookup. A memory bug
# here is a privileged-process compromise, which is exactly what #34's
# worker isolation is meant to contain, so finding such bugs early also
# informs which parser gets a worker next. Needs clang (libFuzzer and
# -fsanitize=fuzzer are clang-only); NOT in `make ci`, which stays
# gcc-only and unprivileged. CI runs each harness for ~20 s (about a
# minute total, .github/workflows/ci.yml); the nightly fuzz.yml runs
# each for much longer. See test/fuzz/README.md.
FUZZ_CC ?= clang
FUZZ_CFLAGS := -g -O1 -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

fuzz-manifest: test/fuzz_manifest

fuzz-environ: test/fuzz_environ

fuzz-elf: test/fuzz_elf

test/fuzz_manifest: test/fuzz/fuzz_manifest.c src/anticheat_daemon.c src/sha256.c src/sha256.h src/anticheat.h src/ac_open.c src/ac_open.h src/ac_worker.c src/ac_worker.h src/ac_posture.c src/ac_posture.h
	@command -v $(FUZZ_CC) >/dev/null || { echo "fuzz targets need clang (libFuzzer): install clang or pass FUZZ_CC=<path>"; exit 1; }
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ $< src/sha256.c src/ac_open.c src/ac_worker.c src/ac_posture.c -ldl

test/fuzz_environ: test/fuzz/fuzz_environ.c src/anticheat_daemon.c src/sha256.c src/sha256.h src/anticheat.h src/ac_open.c src/ac_open.h src/ac_worker.c src/ac_worker.h src/ac_posture.c src/ac_posture.h
	@command -v $(FUZZ_CC) >/dev/null || { echo "fuzz targets need clang (libFuzzer): install clang or pass FUZZ_CC=<path>"; exit 1; }
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ $< src/sha256.c src/ac_open.c src/ac_worker.c src/ac_posture.c -ldl

test/fuzz_elf: test/fuzz/fuzz_elf.c src/anticheat_daemon.c src/sha256.c src/sha256.h src/anticheat.h src/ac_open.c src/ac_open.h src/ac_worker.c src/ac_worker.h src/ac_posture.c src/ac_posture.h
	@command -v $(FUZZ_CC) >/dev/null || { echo "fuzz targets need clang (libFuzzer): install clang or pass FUZZ_CC=<path>"; exit 1; }
	$(FUZZ_CC) $(FUZZ_CFLAGS) -o $@ $< src/sha256.c src/ac_open.c src/ac_worker.c src/ac_posture.c -ldl

# ELF seed corpus: a freshly compiled tiny shared library (valid ELF64
# with the symbol names fuzz_elf looks up), generated into the build
# tree so no binary blob is committed. libFuzzer mutates from there.
# Committed minimized ELF regression seeds (test/fuzz/corpus/elf/*.so)
# are copied in alongside so per-push CI fuzzes them too. The copy
# lives on the phony target, not the file rule: a file rule would be
# skipped as up-to-date on incremental local builds and newly added
# or changed committed seeds would silently go missing locally
# (clean CI builds were never affected).
fuzz-elf-seed: test/fuzz/corpus-build/elf/seed.so
	@mkdir -p test/fuzz/corpus-build/elf
	@cp test/fuzz/corpus/elf/*.so test/fuzz/corpus-build/elf/ 2>/dev/null || true

test/fuzz/corpus-build/elf/seed.so: test/fuzz/elf_seed.c
	@mkdir -p $(dir $@)
	$(CC) -O2 -fPIC -shared -o $@ $<

# pagination/cap smoke test (Phase 5.4): mock returns n_vmas=5000, n_mods=1100,
# n_events=70 when AC_MOCK_PAGINATION=1; pagination_test proves begin/get/end
# truncation and AC_GET_EVENTS_MAX_BLOCK_MS clamping.
# Only builds it, like process-vm-test: test/mock_test.sh runs both, because
# without the mock preloaded they need the real module and root.
pagination-test: test/pagination_test

test/pagination_test: test/pagination_test.c src/anticheat.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

# run the daemon CLI against the userspace mock (no kernel module, no root)
test-mock: mock daemon pagination-test process-vm-test
	./test/mock_test.sh

# CI entry point: rebuild all userspace with warnings-as-errors and run the
# full no-root test suite.  (The kernel module build needs real kernel
# headers and is exercised separately in CI against a prepared kernel tree.)
#
# Every name in CI_TARGETS must resolve to something to do on a clean tree:
# a .PHONY name whose rule got deleted is "Nothing to be done" and exits 0,
# which is how ac-report-url-test went unbuilt and unrun (#91).
CI_TARGETS := daemon mock ac-open-regular-test posture-test baseline-test ac-report-status-test ac-report-url-test daemon-robustness-test pagination-test process-vm-test

ci:
	$(MAKE) clean
	@for t in $(CI_TARGETS); do \
		$(MAKE) --no-print-directory -sn $$t | grep -q . || \
			{ echo "ci: target '$$t' has no recipe -- nothing would be built or run" >&2; exit 1; }; \
	done
	$(MAKE) CFLAGS="-O2 -Wall -Wextra -Werror" $(CI_TARGETS)
	./test/mock_test.sh

clean:
	@if [ -d $(KDIR) ]; then $(MAKE) -C $(KDIR) M=$(PWD) clean; fi
	rm -f anticheat test/ac_open_regular_test test/ac_open_proc_regular_real test/libmock_anticheat.so test/priv_drop_test test/render_hook_test test/mount_ns_probe test/anon_exec_test test/thread_exit_migration_test test/thread_spawn_after_protect_test test/clone_vm_exec_test test/process_vm_test test/pagination_test test/ioctl_fuzz test/posture_test test/baseline_test test/ac_report_status_test test/ac_report_url_test test/daemon_robustness_test test/libwaitpid_eintr_fault.so test/vklayer_privsep_test test/fuzz_manifest test/fuzz_environ test/fuzz_elf
	rm -rf test/lld test/fuzz/corpus-build

# 0711, not 0755: when a process cannot read the file it runs, execve sets
# its dumpable flag to fs.suid_dumpable instead of 1.  The sandboxed workers
# re-exec this binary as uid 65534, so with that sysctl at 0 (the kernel's
# default) or 2, no other unprivileged process of that uid can attach to one
# while it starts.  With it at 1 the mode does not help (#163).
install: all
	install -D -m 0711 anticheat /usr/local/sbin/anticheat
	install -D -m 0644 anticheat.ko /lib/modules/$(KVER)/extra/anticheat.ko
	install -d -m 0755 /var/lib/anticheat/baselines
	depmod -a
	@echo "installed. load with: sudo modprobe anticheat  (or insmod ./anticheat.ko)"

uninstall:
	rm -f /usr/local/sbin/anticheat
	rm -f /lib/modules/$(KVER)/extra/anticheat.ko
	depmod -a

# SteamOS / immutable-distro install: everything lives under $(DECK_PREFIX)
# (default: ~/.local/share/anticheat), which survives OTA image updates
# because it's in the user's home, not the read-only system image. No
# /lib/modules write, no depmod — the module is loaded directly by path.
install-deck: all
	install -D -m 0711 anticheat $(DECK_PREFIX)/bin/anticheat
	install -D -m 0644 anticheat.ko $(DECK_PREFIX)/anticheat.ko
	install -d -m 0755 $(DECK_PREFIX)/baselines
	@echo "installed under $(DECK_PREFIX)"
	@echo "load with: sudo insmod $(DECK_PREFIX)/anticheat.ko"
	@echo "run the daemon with: sudo AC_BASELINE_DIR=$(DECK_PREFIX)/baselines $(DECK_PREFIX)/bin/anticheat start"

uninstall-deck:
	rm -rf $(DECK_PREFIX)

.PHONY: all module daemon mock ac-open-regular-test real-test test-mock priv-drop-test render-hook-test lld-render-lib mount-ns-test thread-exit-migration-test thread-spawn-after-protect-test clone-vm-exec-test process-vm-test pagination-test ioctl-fuzz posture-test baseline-test ac-report-status-test ac-report-url-test daemon-robustness-test vklayer-privsep-test fuzz-manifest fuzz-environ fuzz-elf fuzz-elf-seed ci clean install uninstall install-deck uninstall-deck
