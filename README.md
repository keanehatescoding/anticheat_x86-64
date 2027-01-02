# kernel-anticheat

A Linux kernel-mode anticheat: a loadable kernel module (LKM) that performs
kernel-level integrity checks and enforces process protection, plus a
userspace daemon/CLI that talks to it over a small ioctl interface
(`/dev/anticheat`).

> **Purpose:** defensive security instrumentation. It detects tampering with
> the running kernel (syscall hooks, hidden modules) and with protected
> processes (RWX code caves, debugger attaches, runtime code patching).
> It is **not** designed to bypass any protection.

## Architecture

```
┌────────────────────────────┐        ┌──────────────────────────────┐
│  userspace                 │ ioctl  │  kernel                      │
│  anticheat daemon/CLI      │◄──────►│  anticheat.ko (LKM)          │
│  · status / protect / scan │        │  · syscall table discovery   │
│  · baselines (SHA-256)     │        │  · syscall integrity checks  │
│  · monitor loop (start)    │        │  · module enumeration        │
└──────────────┬─────────────┘        │  · protected process registry│
               │ HTTP (opt-in,        │  · ptrace denial (kprobe)    │
               │  AC_REPORT_URL)      │  · fork/exec/exit tracing    │
               ▼                      │  · VMA scan (RWX + anon-exec)│
┌────────────────────────────┐        │  · event ring buffer         │
│  server/ac_server.py       │        └──────────────────────────────┘
│  (optional, separate host) │
│  · report ingestion        │
│  · ban list (SQLite)       │
└────────────────────────────┘
```

### Kernel module features

1. **Syscall table discovery + integrity.** The module locates
   `sys_call_table` without `kallsyms_lookup_name` (not exported since 5.7):
   it resolves the `__x64_sys_read`/`__x64_sys_write` handler addresses with
   kprobes, then scans the kernel image for the 8-byte slot equal to the read
   handler and cross-validates with the write handler. Every table entry is
   then checked to lie inside the core kernel text (`[_stext, _etext)`) and
   outside any loaded module — the classic rootkit hook (redirecting a
   syscall into module/vmalloc memory) is flagged and reported as
   `AC_EV_SYSCALL_HOOK`. Separately, every handler address is snapshotted
   and SHA-256-checksummed once at module load; each later check (periodic,
   or on demand via `anticheat syscalls`) recomputes the checksum and
   compares per-slot against that boot baseline, flagging an entry whose
   handler changed while still passing the core-text check as
   `AC_EV_SYSCALL_REDIRECT` — an in-text redirect (e.g. sys_read →
   sys_write) that the range check alone can't see (see #63).

2. **Module enumeration.** The kernel-internal module list is walked
   (preemption disabled, since `module_mutex` is not exported) and compared
   by the daemon against `/proc/modules`, detecting modules hidden from
   procfs.

3. **Protected process registry.** Processes are registered by pid; the
   registry stores `task_struct` references (namespace-safe, immune to pid
   reuse). **Protection is inherited by forked children** (tracked with a
   kretprobe on `kernel_clone`).

4. **ptrace denial.** A kprobe on `__x64_sys_ptrace` (and the ia32 and,
   with `CONFIG_X86_X32_ABI`, x32 entries) intercepts attach/debug requests
   against protected processes. A request aimed at the caller's own thread
   group is left to the kernel, which already refuses it with `-EPERM`. One
   protected process tracing another is denied like any other tracer, on
   purpose: otherwise a compromised child of the game could attach to it.
   This also stops crash handlers that run as a separate process and ptrace
   the game (Crashpad, Breakpad), so those crash reports are lost. The request
   argument is rewritten to an invalid value, so the syscall fails cleanly
   with `-EIO` and has **no side effects** (the attach never happens). Per
   policy (`ac_policy` bit 0, default on) the offending tracer is also
   SIGKILLed from a private workqueue (safe from atomic kprobe context).
   `process_vm_readv`/`process_vm_writev` — the standard way to read or
   write another process's memory without ever calling `ptrace(2)` — get
   the same treatment via their own kprobes (native and ia32 entries): the
   pid argument is rewritten to an invalid value, so the syscall fails
   cleanly with `-ESRCH` before touching a single byte of the protected
   process's memory, and the same kill policy applies.

5. **Fork / exec / exit tracing.** kretprobe on `kernel_clone` (inheritance +
   events), kprobe pre-handlers on `do_exit` and `__x64_sys_execve[at]`/
   `__ia32_compat_sys_execve[at]` (execve/execveat have distinct compat
   syscall definitions, so the ia32 syscall table entry is the compat
   wrapper, not the generic ia32 stub), plus the x32
   `__x64_compat_sys_execve[at]` stubs on kernels built with
   `CONFIG_X86_X32_ABI`. If the kernel is built with the ia32 or x32 ABI, a
   missing probe for that ABI is reported as a degraded load. Fork inheritance and exec tracing
   key off thread-group membership, not the exact registered `task_struct`,
   so a worker thread of a protected process that calls `fork()`/`execve()`
   is covered too.

6. **VMA memory scan.** A snapshot of the process address space is built
   under the mmap read lock (maple-tree iterator) and served to userspace
   via begin/get/end ioctls (kept under the 14-bit ioctl size limit).
   Executable+writable ("RWX code cave") mappings are flagged — the classic
   runtime code-injection signature. Executable mappings with **no backing
   file at all** are flagged too (`AC_EV_ANON_EXEC`): legitimate code is
   always backed by a file (the binary or a shared library), so this also
   catches the write-then-`mprotect(R-X)` pattern, where shellcode is
   written to a RW mapping and then made executable — W and X are never
   both set at the same instant, so it never trips the RWX check. `vdso`
   and `vvar` legitimately show up in this category too (present from
   process start, never changing); the daemon's periodic scan tracks each
   protected pid's count from when it was first observed and only alerts
   on a *later increase*, so those don't generate noise (see
   `anon_baseline_check()` in the daemon).

7. **Event ring buffer.** Fixed-size ring of security events consumed by the
   daemon (`events`, and periodically by `start`).

8. **Module pinning.** While the daemon holds `/dev/anticheat` open (or after
   `anticheat lock`), `rmmod` fails with `EBUSY`.

### Userspace

```
anticheat status                     module status
anticheat protect --pid N            protect a process (children inherit)
anticheat protect --pid N --ns-of REFPID   protect a pid namespace-relative
                                      to host-pid REFPID (see below)
anticheat protect --pid N --starttime T    only if N is still the process that
                                      started at T (see below)
anticheat protect --pid N --jit      mark as a known JIT-using binary
                                      (anon-exec growth logs, isn't auto-reported)
anticheat protect --comm NAME [--jit]   protect by comm name
anticheat unprotect --pid N [--starttime T]
anticheat list                       list protected processes
anticheat scan --pid N               VMA scan, RWX + anon-exec detection
anticheat scan --pid N --hash --save    create memory-integrity baselines
anticheat scan --pid N --hash --check   verify runtime memory vs baseline
anticheat scan --pid N --check-hooks    Vulkan + GLX/OpenGL + EGL present-call hook check
anticheat scan --pid N --check-preload  LD_PRELOAD check (heuristic, not a verdict)
anticheat scan --pid N --check-vklayers Vulkan-layer env var check (heuristic, not a verdict)
anticheat scan --pid N --check-implicit-layers  implicit Vulkan-layer manifest check (heuristic)
anticheat syscalls                   verify syscall table integrity
anticheat modules                    detect modules hidden from /proc/modules
anticheat vmcheck                    VM/hypervisor detection (heuristic, not a verdict)
anticheat posture [--require-posture=eac-v2]   Secure Boot, lockdown, IOMMU, ...
                                      (read-only report, see below)
anticheat events [--watch]           dump security events
anticheat lock | unlock              pin / unpin the kernel module
anticheat start [--foreground]       monitoring daemon (events + periodic checks)
```

A pid alone doesn't say which process is meant: the process may have exited,
and its pid may have gone to another one. With `--starttime T`, the kernel
module compares `T` with the start time of the process that it found under
that pid, and refuses the command (`ESTALE`) if they differ. Without it, the
command applies to whatever process has the pid. `protect --comm` always uses
this check: it reads the start time before it checks the name, so the process
whose name matched is the one that gets protected, or none is. It exits with 1
if it protected no process at all. A process that
runs another program (`execve`) keeps its start time, so this check doesn't
notice that.

`scan` prints `start-time: N`, which is the value for `--starttime`. `N` is `SCAN_BEGIN.starttime`, which matches
`/proc/<pid>/stat` field 22 (`starttime`): **USER_HZ clock ticks since boot**
(`getconf CLK_TCK` reports the same tick rate), not wall-clock time or
nanoseconds. The kernel takes it from `task->start_boottime`, converted by
`div_u64(task->start_boottime, NSEC_PER_SEC / USER_HZ)`, for the same pinned
task used for `SCAN_BEGIN.resolved_pid` and the scanned `mm`. Builds require
`NSEC_PER_SEC % USER_HZ == 0`. Field 22 is shown for a reader in the **init
time namespace**; a process in a non-init time namespace can see a
time-namespace-adjusted `/proc` value. The daemon is expected to read `/proc`
in the init time namespace. Pid namespace-relative input `pid` still uses
`resolved_pid` for host `/proc` access.

For scans that begin at `SCAN_BEGIN`, a nonzero discovery-time `starttime`
closes PID-reuse races between the kernel resolving `pid` and this daemon
opening `/proc/<pid>/mem`: the hardened opener checks process field 22
before and after opening. The converted paths are `cmd_scan` (including `--hash` and `--check`),
`find_render_lib_maps` + `check_render_lib`, and their `mem` opens. The
periodic render-hook check reaches the same code and validates identity
against its own `SCAN_BEGIN`; the window between its `LIST_PROTECTED`
snapshot and that `SCAN_BEGIN` is still unprotected. Other `mem`, `environ`,
`status`, baseline, implicit-layer and periodic checks are not converted and
retain `AC_START_CAPTURE`. Checks rooted at `LIST_PROTECTED` retain
`AC_START_CAPTURE`. **Missing or zero `starttime`, a changed field 22,
target death, PID reuse, or identity/liveness failure is inconclusive
(`EAGAIN`), never clean and never a finding; no `AC_START_CAPTURE` fallback
is used for this discovery-time value.** Callers without discovery-time
starttime retain `AC_START_CAPTURE`, which reads field 22 at call time.
`LIST_PROTECTED` snapshots are not given a `starttime`; reuse between a
`LIST_PROTECTED` snapshot and `SCAN_BEGIN`, and reuse in periodic flows,
remains a separate protected-list issue:
[#139](https://github.com/keanehatescoding/anticheat_x86-64/issues/139).

The daemon (`start`) protects its own pid on startup (so it can't just be
ptrace-attached or debugged away — see `AC_IOCTL_ADD_PROC` in `cmd_start`),
runs the same VM/hypervisor check as `vmcheck` once at startup (logged,
not re-polled — unlike the other periodic checks below, whether the OS
itself is virtualized can't change mid-session), polls security events,
re-checks syscall integrity every 5 s, module
visibility every 10 s, scans protected processes every 30 s (override via
`AC_SCAN_CHECK_INTERVAL`) for RWX mappings and for anonymous-executable
mappings appearing *after* a process was first observed (each pid's
baseline count is recorded on first scan;
`vdso`/`vvar` never trigger since they're present from process start and
never change — see `anon_baseline_check()`), and every 60 s re-hashes every
protected process's executable, file-backed mappings against whatever
baseline was already saved for them via `--hash --save`
(`check_baselines_periodic()`). It never creates a baseline on its own —
only an operator running `--save` on a binary they've already verified
clean does that — so a process with no saved baseline is silently skipped,
not auto-trusted. Every 30 s (override via `AC_RENDER_HOOK_CHECK_INTERVAL`)
it also re-checks every protected process for the same
`vkQueuePresentKHR` inline-hook this checks for on demand via `scan
--check-hooks` (`check_render_hooks_periodic()`) — silent unless it
actually finds a hook, same as the baseline/anon-exec checks, since a
clean result every cycle for every protected process would be log noise
rather than signal. Every 10 s (override via
`AC_LD_PRELOAD_CHECK_INTERVAL` / `AC_VK_LAYER_CHECK_INTERVAL` respectively)
it also checks each newly-protected process's `LD_PRELOAD`
(`check_ld_preload_periodic()`) and Vulkan-layer-activation environment
variables (`check_vk_layers_periodic()`) — see below; unlike the other
periodic checks these warn **at most once per pid**, since
`/proc/<pid>/environ` is fixed at `exec()` time and re-warning about the
same unchanging values every cycle forever would be pure noise. Every
30 s (override via `AC_IMPLICIT_LAYER_CHECK_INTERVAL`) it also re-scans
each protected process's *implicit* Vulkan layer manifests
(`check_implicit_layers_periodic()`) — see below; this one re-checks every
cycle rather than once per pid (manifest files can change while a session
is running, unlike environ), but only warns on a confirmed *growth* in the
unrecognized-layer count for a pid, same baseline-delta design as
anon-exec detection above (incomplete scans are reported separately and
never establish or lower a baseline). Alerts go to syslog (`LOG_AUTH`) and
`/var/log/anticheat.log`.

Baselines are stored in `/var/lib/anticheat/baselines/` (one file per path,
named by a SHA-256 of the path; override the directory with the
`AC_BASELINE_DIR` environment variable, up to 256 segment records per
file). Within that file, each file-backed executable mapping gets its
own record, keyed by `(inode, file offset, size)` rather than path alone
— a library with more than one executable `PT_LOAD` segment gets one
independently-tracked record per segment instead of the last `--save`
silently overwriting the others, and two mappings that happen to share a
starting file offset at different lengths don't evict each other either.
Records are verified against *runs*, not individual VMAs: executable
mappings of the same file that are adjacent in memory with contiguous
file offsets are coalesced first, and each record is hashed across
whatever run holds its file range (#86). Splitting a mapping (e.g.
`madvise(MADV_DONTFORK)` on one page of patched text, which keeps the
pieces from re-merging) therefore changes nothing about the verdict. A
record whose range is only partly mapped executable — a piece was
unmapped, remapped elsewhere or made non-executable, or the file was
rebuilt in place to a different size — can't be verified, and is
reported at `LOG_CRIT` rather than downgraded to a warning or skipped. A
baseline saved by a daemon build predating per-segment records (pre-#51)
is detected as a legacy, unreadable format and reported so an operator
knows to re-run `--save`. `--check` reports mappings whose runtime
content differs from their segment's baseline — a strong signal of
runtime code patching. `--save` itself is
written via a same-directory temp file + `rename()` under an `flock()`
held on the target file, so a write error, a killed process, or two
concurrent `--save` runs against the same path can't corrupt or drop
another segment's already-saved record; a file already holding 256
*other* segments' records fails the save outright rather than silently
dropping it.

### Render-hook detection (Vulkan + GLX/OpenGL + EGL present-call)

`scan --pid N --check-hooks` checks for the classic ESP/overlay/aimbot
technique of inline-hooking the graphics API's frame-present call. It
checks **every** rendering API a Linux game is realistically using:
`vkQueuePresentKHR` in `libvulkan.so` (native Vulkan games, and Proton
D3D9/10/11/12 titles too, since DXVK/VKD3D-Proton translate D3D calls down
to Vulkan), `glXSwapBuffers` in `libGL.so` (native OpenGL games, and older
Proton titles still on wined3d's GL backend instead of DXVK), and
`eglSwapBuffers` in `libEGL.so` (anything using EGL instead of GLX to
create its GL/GLES context — increasingly common under Wayland, and for
GLES-based engines). A process only using one or two of the three cleanly
reports the rest as "not loaded", not an error — most processes only ever
have one mapped.

This needs no signature database and can't go stale across distros or
driver/loader versions: the daemon reads the *exact same on-disk file*
the target process has mapped, parses its ELF section headers directly to
find the target symbol, translates its address through the executable
`PT_LOAD` segment that contains it into a file offset (so lld/mold-style
layouts where a segment's vaddr differs from its file offset compare the
right bytes), and compares those bytes against every *executable* mapping
of that file in the target's memory (`/proc/<pid>/mem`, the same mechanism
`--hash` already uses — see `load_render_reference()`/
`elf_find_symbol_offset()` in the daemon, and
`render_hook_statuses_for()`/`find_render_lib_maps()` for the
library/symbol-parameterized lookup all three APIs share). Only exact
soname matches (`libvulkan.so`, `libvulkan.so.1`, `libvulkan.so.1.4.357`,
…) count, only `PROT_EXEC` mappings are compared, and the reference file
must have the inode the kernel reports for the mapping — so a clean decoy
copy mapped next to a hooked library (read-only or executable) can't stand
in for it. A classic
inline/trampoline hook — patching the function's bytes to jump into
injected code — changes those bytes; an unmodified process matches
byte-for-byte. The reference copy is whatever the target itself is
currently using, read fresh at check time, so there's nothing to maintain
as Mesa/NVIDIA driver or Vulkan loader versions change.

**Compares the symbol's whole declared length, not a fixed guess.** The
ELF symbol table carries each function's actual size (`st_size`); the
check reads and compares exactly that many bytes (clamped to
`[AC_HOOK_CHECK_MIN_BYTES, AC_HOOK_CHECK_MAX_BYTES]` = `[8, 512]`, or a
32-byte default if a symbol's size is unavailable) instead of a fixed
window that could either miss a hook placed further into a longer
function, or — as a real earlier version of this check did — read a few
bytes *past* a short one into whatever follows it. Verified against real
data before relying on it: `glXSwapBuffers` is 17 bytes on a real system
(smaller than the old fixed 32-byte window), `vkQueuePresentKHR` is 81.
`test.sh` proves the actual capability this unlocks, not just that
byte-0 hooks still work: it self-hooks `vkQueuePresentKHR` at offset 40
— past where the old fixed window would have looked — and confirms the
scan still flags it. `st_size` comes from the same
attacker-influenceable file as everything else this check reads, so it's
bounded, never trusted as authoritative on its own.

Deliberately never `dlopen()`s that file, and this isn't a style
preference: the file is whatever the target chose to map (see below),
which isn't a trusted input — a process can map any file it likes under a
library's name. `dlopen()` would run that file's constructors as root. The ELF
symbol table is parsed with plain `pread()` instead, so no code from an
untrusted file is ever executed — verified directly, not just reasoned
about: a constructor planted in a file at an attacker-controlled
mount-namespace path does not run when the check reads it.

**That ELF parse runs in a sandboxed worker too (#34, #161).** When
privsep selects split mode (the same `AC_PRIVSEP` setting and startup
probe as the Vulkan manifest worker below), the section-header, symbol
table and program-header parse moves out of the privileged daemon. The
daemon still finds the executable mappings, opens the library through
`/proc/<pid>/map_files` with its identity check, and reads both the
reference bytes and the target's memory itself. It passes the worker only
that open, read-only descriptor (over the socket, `SCM_RIGHTS`) and the
symbol name. The worker has the same sandbox as the manifest worker plus a
256 MiB address-space limit, and its own seccomp allowlist lets it only
`pread()` the descriptor, write one fixed reply, and allocate. The daemon
validates the reply before using it. A missing symbol or a malformed file
is inconclusive, exactly as before. Trust limit: the daemon does not
verify that the offset the worker returns really is the requested
symbol, so a lying worker could point the check at other, unchanged
bytes of the same library and hide a hook (or at changed bytes and fake
one). Making the worker lie requires a crafted library, the worker's
only input, and a target that maps a crafted library already defeats
this check without any exploit (the hook can live in the file itself),
so the worker adds no new evasion; it removes root code execution from a
parser bug. The check detects in-memory patching of an honestly mapped
library. Availability limit: the worker runs as the shared `nobody` uid, so
any other process running as uid 65534 can kill or stop it and make a
lookup fail without controlling the library. The
lookup is then inconclusive, and in `AC_PRIVSEP=auto` mode repeated
failures lead to the in-process fallback below. Tracing limit: where the
host lets same-uid processes trace each other
(`kernel.yama.ptrace_scope=0`, or a kernel without Yama), such a process can
also attach to the worker in the moment between its `execve` and its first
instruction that makes it non-dumpable again, and then change the reply.
The daemon cannot detect that: a valid-looking wrong offset can hide a hook
or fake one, and it does not count as a worker failure. Installing the
binary as `0711`, as `make install` and the packages do, closes that moment:
the kernel keeps a process non-dumpable from the start of `execve` when it
cannot read the file it runs. That needs `fs.suid_dumpable` to be 0 (the
kernel's default) or 2 (set by many distributions); with the debugging value
1 the worker still starts dumpable, and `0711` does not help. A binary that uid 65534 can read (a build run
from the source tree, or the extracted release archive) still has it, so
install the binary with `install -m 0711`, or keep
`kernel.yama.ptrace_scope` at 1 or higher. Do not run other services as
`nobody` on a host that relies on this check. The one-shot `scan --check-hooks`
treats a worker failure as inconclusive. The periodic check counts
worker-failed passes separately from the Vulkan check: in
`AC_PRIVSEP=auto` mode three consecutive failed passes switch it to
in-process parsing with a loud warning, and the first pass with at least
one valid reply and no worker failure switches it back (the same rule
as the Vulkan pass). A worker failure for one library file does not
stop the worker being tried for the process's other files (a second copy
of the same library included) or for other processes, up to three
failures per pass; the next pass then starts at the first process that
cap skipped and that is still protected, so successive passes reach
every process. A process that uses up all three failures by itself is
not started from again; its files past the third stay inconclusive while
the first three keep failing in the worker (in `auto` mode, until the
in-process fallback). Shutdown never
counts as a worker failure or a recovery. `AC_PRIVSEP=required` never falls
back. This counter is logged only; it is not yet in the record
`anticheat status` reads.

Known blind spot, not a bug: this catches in-place byte patching of the
exported function, not a cheat that intercepts the call via `LD_PRELOAD`
symbol interposition or a malicious Vulkan layer — those never touch the
target symbol's actual bytes (neither GLX nor EGL has a layer system, so
that specific gap is Vulkan-only; LD_PRELOAD interposition applies to all
three APIs equally). `--check-preload` and `--check-vklayers` below
partially cover both cases, as heuristic signals, not verdicts — see the
environment-variable-only caveat on the Vulkan-layer one specifically.
Also known and not yet covered: hooks placed inside DXVK/VKD3D's own
translation-layer code (rather than in `libvulkan.so` itself) or in the
Vulkan loader's internal dispatch table (rather than the exported symbol)
are both invisible to a check that only verifies the exported symbol's own
bytes. A symbol with no size info in the ELF symbol table (stripped or
unusual builds) falls back to the old 32-byte default window, so a
sufficiently deep detour into an unsized symbol could still be missed.

**Reads the file actually mapped.** The kernel-side VMA scan reports a
path string for the target's library, and that string doesn't reliably
name the mapped file: in a container/sandbox (Flatpak, Steam Runtime) a
private bind-mount can put a different file at that path, and matching on
inode number alone isn't enough either, since another filesystem can hold
a file with the same inode number. The daemon instead opens the reference
through `/proc/<pid>/map_files/<start>-<end>`, which follows the VMA's own
file — same device *and* inode, whatever namespace, mount or unlink state
its path is in. `test/mount_ns_probe.c` + a real `unshare --mount`
namespace in `test.sh` exercise the bind-mount case directly against a
real loaded module.

A mismatch only counts as a hook once the address it was read from is
confirmed to belong to the library load: either a mapping of the same
file at the same load offset (the text itself, patched in place), or a
hole inside the library's mapped span bounded on both sides by its own
mappings (a page swapped for an anonymous copy), each where the file's
program headers put it in that load. A stray mapping of one later page of
the library elsewhere predicts the symbol in unrelated memory; that
prediction is ignored rather than reported as a hook, also with a separate
copy of the library next to that memory. A library that is mapped but
nowhere executable makes the check inconclusive.
`test/daemon_robustness_test.c` covers these cases without the module.

`scan --check-hooks` is the on-demand, human-facing form; the same
detection also runs automatically every 30 s against every protected
process from the `start` monitoring loop (see above) — a hook installed
mid-session gets caught without anyone running a manual scan.
`test/render_hook_test.c` proves the detection itself works (self-hooks a
given library/symbol pair — `vkQueuePresentKHR`/`libvulkan.so.1` by
default, or any other pair via `argv[1]`/`argv[2]`, e.g.
`glXSwapBuffers`/`libGL.so.1` or `eglSwapBuffers`/`libEGL.so.1` — in a
throwaway process), and `test.sh` exercises all three APIs separately: the
one-shot `scan --check-hooks` path and the periodic monitoring-loop path,
against a real loaded module, for each of Vulkan, GLX/OpenGL, and EGL.

### LD_PRELOAD and Vulkan-layer detection

`scan --pid N --check-preload` and `scan --pid N --check-vklayers` both
read a process's `/proc/<pid>/environ` for specific variables and report
them if set. Together these close the two documented render-hook blind
spots above: a cheat that intercepts `vkQueuePresentKHR` via library
interposition or a Vulkan layer, rather than inline-patching bytes, never
shows up in the render-hook check, since neither ever touches the target
function's actual code — but both require setting something in the
process's environment to get loaded in the first place, with one
exception, closed separately below: an *implicit* Vulkan layer needs no
environment variable at all.

`--check-preload` looks for `LD_PRELOAD` and `LD_AUDIT`; when a name is
set more than once it reports the last entry, the one `ld.so` acts on.
`--check-vklayers` looks for
`VK_INSTANCE_LAYERS`/`VK_LOADER_LAYERS_ENABLE` (force-enabling a layer by
name — the older and current Vulkan loader mechanisms respectively) and
`VK_LAYER_PATH`/`VK_ADD_LAYER_PATH` (pointing the loader at additional
manifest directories, which is how an attacker's own layer becomes
discoverable at all) — both share one internal primitive
(`ac_read_environ_vars()`) that reads `environ` once and checks every
candidate name in the same pass, rather than reopening the file per
variable.

`environ` is read directly rather than trusted from anywhere the process
itself could have relabeled at runtime: it's populated once by the kernel
at `exec()` and never updated by the process's own later `setenv()`
calls, so this reflects what the process actually launched with.

**The read and the parse run in a sandboxed worker (#34, #163).** In split
mode (the same `AC_PRIVSEP` setting and startup probe as the Vulkan manifest
worker below) the daemon opens `/proc/<pid>/environ` with its identity check
and passes a worker only that read-only descriptor and the variable names to
look for. The worker has the ELF worker's sandbox and 256 MiB address-space
limit, reads the file, and returns one fixed-size reply that the daemon
validates before using it. The lookup of implicit layers'
`disable_environment` variables (next section) uses the same worker and gets
back only whether each name is set. Each worker sees one process's
environment, so a compromised worker can only lie about the process that
supplied its input; that process can also overwrite its own environment block
without any exploit.

A worker failure is always inconclusive, never "not set": the one-shot checks
say so, the periodic checks try the process again on the next pass, and an
implicit layer whose disable state could not be read stays listed. The three
periodic checks that read environments share one count of consecutive failed
passes, separate from the Vulkan manifest and ELF counts, with the ELF
worker's rules: at most three failures per pass, the next pass of the same
check starts at the first process that limit skipped, and in
`AC_PRIVSEP=auto` mode three consecutive failed passes switch to in-process
parsing with a loud warning until a pass succeeds. This count is logged only;
it is not in the record `anticheat status` reads.

An environment can hold passwords and tokens that only its owner may read, so
the daemon does not give one to a worker that another `nobody` process could
trace while it starts (the tracing limit in the render-hook section). Before
every use it checks that `kernel.yama.ptrace_scope` is 1 or higher, or that
uid 65534 cannot read the daemon binary (installed as `0711`) and
`fs.suid_dumpable` is not 1. If neither holds, `AC_PRIVSEP=auto` parses in the
daemon and logs a warning naming the fix, and `AC_PRIVSEP=required` makes
these checks inconclusive.

**Deliberately heuristics, not verdicts.** `MangoHud`, `gamemode`,
`gamescope`, and plenty of other completely legitimate tools use both
`LD_PRELOAD` and Vulkan layers routinely — MangoHud's overlay *is* a
Vulkan layer. A game running with an FPS overlay or a compatibility shim
is normal, not suspicious, and both checks say so explicitly in their
output rather than framing every hit as an alert. In the periodic
monitoring loop both log at `LOG_WARNING`, not `LOG_ALERT`/`LOG_CRIT` —
which matters beyond just log severity: the ban-pipeline auto-report hook
in `logmsg()` only fires at `LOG_ALERT`/`LOG_CRIT`, so a detection here is
visible to an operator in the log but does **not** by itself accumulate as
a report against a `client_id`. It's a fact for a human reviewing other
evidence to correlate against, the same design instinct as anon-exec
detection flagging presence rather than passing judgment.

`test.sh` exercises both checks the same way: a negative case (a plain
victim process reports nothing set) and a positive case (a victim
launched with the relevant variable set to something harmless — for
`LD_PRELOAD`, its own libc, inert since the dynamic linker already loads
it regardless; for `VK_LAYER_PATH`, `/tmp`, since the check only reads the
variable's value and never invokes the Vulkan loader) through both the
one-shot `scan` path and the periodic monitoring-loop path, against a real
loaded module.

### Implicit Vulkan-layer manifest detection

`--check-vklayers` only covers the environment-variable activation path.
An *implicit* Vulkan layer manifest dropped directly into one of the
loader's default search directories is auto-enabled with no environment
variable involved at all — exactly what `scan --pid N --check-implicit-layers`
closes, by directly replicating what the Vulkan loader itself does:
enumerate the same directories it searches — both the target user's own
per-user paths (`~/.config/vulkan/implicit_layer.d/`,
`~/.local/share/vulkan/implicit_layer.d/` — the more realistic injection
vector, since writing there needs no elevated privilege at all) and the
system-wide ones (`/etc/vulkan/implicit_layer.d/`,
`/usr/share/vulkan/implicit_layer.d/`, and their `/usr/local/...`
counterparts) — parse each `*.json` manifest found, and cross-reference
against the target's own `environ` (reusing `ac_read_environ_vars()`) to
determine whether each discovered layer is actually active for that
specific process right now: present, and not disabled via its own
`disable_environment` variable (if the manifest defines one).

Since the daemon runs as root but the target runs as its own user, the
per-user paths are resolved against *that user's* home directory — read
from `/proc/<pid>/status`'s `Uid:` line, then `getpwuid_r()` — not root's
own `$HOME`, which would silently miss the entire per-user vector.

**Manifests are parsed, never executed, and never trusted as well-formed.**
This is exactly the kind of file the check exists to be suspicious of, so
`ac_parse_layer_manifest()` is a small, targeted parser for the specific
fields this schema needs (each layer's `name`, `library_path`, whether it has
`component_layers`, and the first key inside its `disable_environment` object) — not a general JSON parser, bounded
and defensive throughout, the same posture as `elf_find_symbol_offset()` in
the render-hook check.
Nothing from a discovered layer's `library_path` is ever opened or loaded,
only reported. Verified directly, not just reasoned about: a truncated,
syntactically-broken manifest and 500 bytes of raw random data dropped in
the same directory don't crash or hang the check, they're just skipped.

**Every layer in a manifest is checked.** One file can describe several
layers, and the Vulkan loader accepts member names in any case (`"Name"`) and
with JSON escapes, so the daemon does too. It reports each layer that has a
`name` and a `library_path`, and each meta-layer, which has `component_layers`
instead of a library and makes the loader load those layers; that one is listed
with `(no library_path)`. It reports up to 8 per file. A file with more than that
counts as not fully read, like one over 64 KiB: the scan reports the layers it
has and says that its coverage is incomplete.

**A `disable_environment` only counts if it can't be misread.** It hides a
layer from the report, so a manifest could be written to make the daemon see
a different variable than the loader does. If a file is unusual in a way that
could do that, the daemon looks up the variable of none of its layers. That is
the case when a member it uses (`layer` or `layers`, `name`, `library_path`,
`component_layers`, `disable_environment`) is repeated or not spelled exactly like this, when there
is another object beside the layers, or when the file is cut short. A layer's
variable also doesn't count if any of the values used for that layer contains
escapes or invalid UTF-8, or is longer than 255 bytes. A layer whose variable
doesn't count is reported as unconfirmed, even if the process has disabled it.

**Manifest parsing runs in a short-lived sandboxed worker (#34).** The
one-shot `scan --check-implicit-layers` path no longer parses manifest
bytes in the privileged daemon: each manifest (at most 64 KiB) is sent
over a socketpair to a re-exec of the daemon binary running as uid/gid
65534 (`nobody`) with all capabilities cleared (bounding and
ambient sets included), `no_new_privs`, an empty environment, no other
open file descriptors, a kill-on-violation seccomp filter, and a 1-second
self-kill (`alarm()` plus a hard `RLIMIT_CPU`); the parent validates the
fixed-shape reply strictly and reaps the worker without ever hanging.
Content can never make the result inconclusive — invalid UTF-8 bytes are
sanitized to `?` by the worker and empty fields are still listed, exactly
as the legacy parser listed them; only sandbox/transport failures are
inconclusive. Which mode was used is printed by the scan itself
(`Implicit Vulkan-layer check (privsep: split)`), by `anticheat status`,
and in the daemon's startup log. Two environment variables control it,
checked per process and reported by name:
`AC_PRIVSEP=auto` (default) probes the sandbox once at startup with a
real round trip and, if the host cannot run it (no
`CAP_SETUID`/`CAP_SETGID`/`CAP_SETPCAP`, no unprivileged uid), prints a
loud warning and falls back to in-process monolithic parsing so detection
is retained; `AC_PRIVSEP=required` forbids that fallback (worker failures
are inconclusive instead); `AC_PRIVSEP=off` selects monolithic parsing.
`AC_VKLAYER_SPLIT=0` (also `off`/`no`/`false`/`monolithic`/`emergency`) is
the emergency off-switch for monolithic parsing when `AC_PRIVSEP` is unset,
and unrecognized values fail safe toward isolation. Two plain facts about
the worker identity: uid/gid 65534 is the shared conventional `nobody`
identity, not a unique dedicated account — the isolation comes from zero
capabilities, seccomp, and the post-exec non-dumpable flag (which blocks
new same-uid ptrace attaches once the worker has set it; see the tracing
limit in the render-hook section for the moment before that), not from uid
uniqueness; and the installed daemon binary
must be world-executable but should not be world-readable (mode `0711`, as
`make install` and the packages install it; see the tracing limit for why),
because the worker `fexecve`s it as uid 65534 after dropping
privileges — a `0700` install makes the probe fail with `EACCES`; in
`AC_PRIVSEP=auto` mode the failed probe prints the warning described
above before selecting monolithic parsing, while `AC_PRIVSEP=required`
keeps worker failures inconclusive and never selects monolithic
parsing.
Periodic implicit-layer checks use the same batch worker: each pass sends
its manifests in up to eight batches to fresh sandboxed workers. In
`AC_PRIVSEP=auto` mode, a failed startup probe selects the monolithic
fallback above for the rest of the daemon's lifetime, and three
consecutive worker-failed periodic passes switch a started daemon to
in-process monolithic parsing with a loud warning (and the fallback flag
is published for `status`); `AC_PRIVSEP=required` never falls back and
keeps failed passes inconclusive. One exception to the startup-probe
wording above: under `AC_PRIVSEP=required`, a failed startup probe does
not stop periodic passes from trying the worker, and a later successful
pass restores and publishes `split` mode without a restart. A pass counts
as successful only when at least one batch exchange completed and the
whole split parse succeeded: a first batch that completes followed by a
later batch that fails is a failed pass and does not publish `split`.
This is separate from `AC_PRIVSEP=auto` startup fallback. After a failed
startup probe the mode is `unavailable-fallback` if the daemon parses in-process
instead, and `unavailable-required` if `AC_PRIVSEP=required` forbids that, so
that checks are inconclusive while the worker keeps failing. `status` reads
the live daemon's published policy record (mode, consecutive failure
count, fallback flag) rather than probing the worker itself, and accepts
it as current only when the daemon's live record lock on that inode
confirms it still matches in-memory policy; otherwise (no record,
invalid/stale record, or a publication failure that released the old
lock) it falls back to its own startup-probe result, labeled as a local
probe (not the daemon's policy). The daemon holds that lock while the
record matches its policy, releases it before each attempted update,
logs failed publications and retries them, and removes a stale record
when it can. A manifest path resolving to the record inode is refused
(and the lock re-taken), so a symlink planted in a scanned directory
cannot release the freshness lock by closing that inode. The
startup-probe fallback described above remains separate from this
per-pass policy.

**A small, explicitly non-exhaustive allowlist** of common legitimate
overlay/vendor layer name prefixes (MangoHud, `vkBasalt`, RenderDoc,
LatencyFleX, Steam's overlay and Fossilize layers, and the GPU-vendor/Khronos
layers Mesa/NVIDIA/AMD/Intel ship) keeps the periodic check from warning on
every machine that happens to have a normal Linux gaming setup — verified
against a real one: this machine's actual installed Steam and Mesa layer
manifests were used to catch (and fix) a case-sensitivity bug in the
allowlist before it shipped, not just a synthetic test. This is a
name-based heuristic, not a security boundary — a cheat could name its own
layer `VK_LAYER_MANGOHUD_overlay` to blend in — so the one-shot CLI check
reports every active layer regardless of the allowlist, precisely so a
human reviewing it isn't relying on the name check alone.

**Periodic check re-scans every cycle, not once per pid.** Unlike the
environ-based checks above, manifest files live on disk and can change
while a session is already running, so treating environ's "fixed at
exec()" logic as an excuse to check once wouldn't be correct here. Instead
it reuses `anon_baseline_check()`'s exact design: whatever unrecognized
layers are already active the first time a pid is *completely* observed
become that pid's baseline, silently, and only a *later increase* — a new
unrecognized layer appearing mid-session — is the signal worth a
`LOG_WARNING`. A baseline belongs to that process instance (pid plus
start time): a successor reusing the same numeric pid does not inherit
its predecessor's threshold. A partial observation (a directory whose
listing failed or hit the enumeration budget, manifests not selected
because the pass bound was reached, an unreadable or byte-capped
manifest, one with more than 8 layers, or a disable key on an unrecognized
layer that could not be proven) can never establish or lower a baseline. Disable-state
uncertainty on an allowlisted layer alone does not change the
unrecognized-layer count and does not block a baseline update.
Flood, excess-layer, and unconfirmed-observation warnings do not by
themselves confirm growth: they can appear without any growth. An
excess-layer warning alone means the per-pid display limit (64) was
reached after classification counted every active layer, not that
classification was incomplete: a complete pass can classify every
allowlisted layer, list 64, warn that further observations were omitted
from the listing, and still establish a baseline. A flood warning
alone only reports a directory above the flood threshold: it does not by
itself mean coverage was incomplete or confirm growth, since a pass can
still read every manifest in it. Coverage is incomplete only when the
enumeration or pass budget, a failed listing, an unreadable or byte-capped
manifest, or one with more than 8 layers actually leaves layers
unexamined, or an unproven
disable key on an unrecognized layer leaves that layer's contribution to
the unrecognized count uncertain; the partial-scan and
unconfirmed-observation warnings describe those cases. A manifest whose
every spelling is gone (`ENOENT`/`ENOTDIR`) is an intentional skip and
does not mark its directory incomplete; read or identity failures do.
An entry whose identity cannot be established at selection is not
admitted as a new manifest and marks its directory incomplete. When a
directory
exceeds one pass's budget, successive passes examine rotating windows
rather than a cumulative union: a layer added
in one window can be masked by baseline layers omitted from the same
pass even though the incomplete-coverage warning stays visible. A
system directory that stays larger than the pass bound is never fully
observed in one pass, so it cannot establish or lower a per-pid
baseline; the flood and incomplete-coverage warnings stay visible, and
confirmed growth above a baseline established earlier is still
reported. A complete pass, when the directory fits the pass bounds,
restores exact count comparison against the baseline. Directory
entries that resolve to the same physical manifest (for example a home
`implicit_layer.d` symlinked to a system directory) are selected and
parsed once per pass, while every directory association is preserved:
a manifest reachable from a home still applies to that home, and a
system copy still applies to every target. The recorded identity is
re-verified on the opened file before a shared result is attributed,
owner associations are kept only for spellings that still match, and a
readable alias is tried when the selecting spelling cannot be opened
(magic links stay rejected); if no spelling can supply it, every
associated directory is marked incomplete and retried. `test.sh` proves this
baseline-then-growth behavior
directly: protects a victim with no manifest present yet, confirms the
periodic check logs nothing on its first pass, drops the manifest in
while the daemon is still running, and confirms the very next cycle logs
it.

`test.sh` also proves the full mechanism against a real user's real
`$HOME` (via `$SUDO_USER`, since this all needs to run as root but
resolve a *different* user's paths to mean anything): the negative case,
the positive case, `disable_environment` suppression, and the periodic
baseline/growth behavior, all against a real loaded module.

### VM/hypervisor detection

`anticheat vmcheck` checks whether the OS itself (not any specific
process) is running inside a virtual machine — cheat authors routinely
develop and test inside a VM specifically to keep their real hardware
unbanned, or run the target game itself in one to reverse-engineer this
project in a disposable environment. This is deliberately a system-wide,
one-shot check: unlike the process-specific, continuously-repeated checks
above, whether the OS is virtualized is a fact about the machine as a
whole that can't change mid-session, so `cmd_start()` runs it once at
startup and logs the result rather than polling it on a timer.

Two independent, purely userspace signals, needing no kernel module
involvement at all — CPUID and `/sys/class/dmi/id/` both already return
the real, authoritative hardware/firmware answer to any process on the
machine, so routing this through `anticheat_module.c` would add ioctl
surface for no security benefit:

- **CPUID hypervisor-present bit** (leaf 1, ECX bit 31) — the standard
  signal essentially every hypervisor sets by default. If set, leaf
  `0x40000000`'s EBX/ECX/EDX (only architecturally defined once the
  presence bit is set) give a 12-character vendor ID string identifying
  which one — `KVMKVMKVM\0\0\0`, `VMwareVMware`, `VBoxVBoxVBox`,
  `Microsoft Hv`, `XenVMMXenVMM`, `TCGTCGTCGTCG` (QEMU's own software CPU
  emulation, distinct from KVM-accelerated QEMU), `prl hyperv␠␠`
  (Parallels), `bhyve bhyve␠` (where `␠` denotes an ASCII space — spaces
  are part of these vendor ID strings, but literal trailing spaces
  inside a code span are stripped/ambiguous in Markdown rendering).
  `__cpuid()` is used rather than the leaf-range-checked
  `__get_cpuid()` deliberately — leaf `0x40000000` is
  a hypervisor-reserved leaf, not a standard one, and the checked
  function would refuse to read past whatever leaf 0 reports as the max
  standard leaf.
- **DMI/SMBIOS strings** (`sys_vendor`, `product_name`, `board_vendor`
  under `/sys/class/dmi/id/`, typically world-readable) — a corroborating
  signal, not authoritative on its own, that also catches a hypervisor
  that masks the CPUID leaf above but leaves default BIOS/DMI strings in
  place. `Microsoft Corporation` is matched only in combination with a
  `product_name` containing `Virtual Machine` (Hyper-V's actual value),
  not on `sys_vendor` alone — real Microsoft Surface hardware also
  reports `sys_vendor=Microsoft Corporation` and would otherwise be a
  false positive.

**Deliberately heuristic, like the LD_PRELOAD/Vulkan-layer checks above.**
Running in a VM is completely normal for plenty of legitimate reasons —
cloud gaming, CI, testing, GPU-passthrough streaming rigs — so this never
feeds the ban pipeline on its own: both the one-shot CLI command and the
startup check log at `LOG_WARNING`/`LOG_INFO`, never `LOG_ALERT`/
`LOG_CRIT` (the auto-report hook in `logmsg()` is scoped to
`pri <= LOG_CRIT` specifically so heuristics like this stay visible to an
operator without auto-accumulating as a report against a `client_id`).

**Known, unavoidable limitation.** A hypervisor can be explicitly
configured to hide the CPUID leaf above (VMware's
`hypervisor.cpuid.v0 = FALSE`, VirtualBox's equivalent, KVM/QEMU CPUID
masking) and to override the DMI strings above (QEMU's `-smbios` flag).
That defeats both checks — a property of the technique itself, not a
bug more engineering closes (see `THREAT_MODEL.md`).

### Platform posture report

`anticheat posture` reports whether the platform is set up the way that newer
anti-cheats want it. The conditions are those that Easy Anti-Cheat for Linux v2
is reported to look for:

| Condition | Holds if |
|---|---|
| Secure Boot enabled | the `SecureBoot` UEFI variable is 1 |
| TPM 2.0 | a TPM in `/sys/class/tpm` has major version 2 |
| measured boot log | the firmware handed the kernel a TPM event log that isn't empty |
| lockdown in integrity mode | `/sys/kernel/security/lockdown` is `[integrity]` |
| module signatures enforced | `sig_enforce` of the kernel's `module` parameters is `Y`, or it is `N` and lockdown is in integrity or confidentiality mode |
| kexec disabled | `kernel.kexec_load_disabled` is 1, or the kernel has no kexec |
| BPF LSM active | `/sys/kernel/security/lsm` lists `bpf` |
| IOMMU on | `/sys/class/iommu` has an entry |
| IOMMU passthrough off | every group in `/sys/kernel/iommu_groups` is `DMA`, `DMA-FQ` or `blocked`, and the kernel command line doesn't turn passthrough on |

Each one is `yes`, `no` or `unknown`. A file that can't be read makes it
`unknown`, never `no`. Run it as root: only root can read the event log.

The command changes nothing, needs no kernel module, and exits 0 whatever it
finds. With `--require-posture=eac-v2` it exits 2 unless every condition is
`yes`, for use in a script. The daemon doesn't run this check.

**This is advice, not a verdict from Easy Anti-Cheat.** The list comes from
public reports, since Epic's own page couldn't be read when this was written.
The report doesn't check whether the kernel, its modules and the boot loader are
signed with keys that an anti-cheat recognizes, and it doesn't compare the event
log with the TPM.

Two of the conditions matter to this project itself:

- A cheat on a PCIe or Thunderbolt device reads the game's memory by DMA, which
  no kernel module can see. An IOMMU without passthrough is the defense.
- With module signatures enforced, or lockdown in integrity mode, the kernel
  loads `anticheat.ko` only if it is signed with a key that the kernel trusts.
  Whether Easy Anti-Cheat accepts a system with such a module is not known.

For tests, `AC_POSTURE_ROOT` names a directory to read instead of `/`.

### Ban-pipeline reporting (server-side)

Everything above is client-side detection with nowhere for the result to
go. `server/ac_server.py` is a minimal report-ingestion + ban-lookup
service closing that gap — deliberately not an enforcement point, since
this project has no game or matchmaking server to enforce anything against;
it's the API a real one would call.

**Daemon side.** Opt-in via two environment variables passed to
`anticheat start`:

```
AC_REPORT_URL=host:port    # plain HTTP, no scheme -- see TLS note below
AC_REPORT_KEY=<report-key>
```

Unset (the default), reporting is a complete no-op — no network activity
at all. When set, every detection the monitoring loop already logs at
`LOG_ALERT`/`LOG_CRIT` (syscall hook, hidden module, ptrace deny, baseline
tamper, anon-exec growth, render hook — see `logmsg()`) is also POSTed to the server as
`{client_id, event_type, detail, ts}`. `client_id` is `/etc/machine-id`
(falls back to the hostname). A hung or unreachable server can't stall
detection: connect/send/receive are all bounded to 3s (`ac_connect_timeout()`
does a non-blocking connect + `poll()`, since `SO_SNDTIMEO`/`SO_RCVTIMEO`
alone don't bound `connect()` itself on Linux — a host that blackholes SYN
packets rather than refusing them would otherwise hang for the kernel's TCP
retry timeout, not 3s), and a failed or partially-sent report only logs a
local warning, never blocks or crashes the monitoring loop. DNS resolution
via `getaddrinfo()` is not itself timeout-bounded — configure
`AC_REPORT_URL` as a literal IP if that matters for your deployment.

**Unix-domain-socket transport, as an alternative to plain HTTP-over-TCP
(#67).** Set `AC_REPORT_URL=unix:///path/to/socket` instead of
`host:port` to send the exact same HTTP/1.1 request over an `AF_UNIX`
`SOCK_STREAM` socket rather than a network connection — the natural fit
when the daemon and `ac_server.py` are co-located on the same host,
which removes the plaintext-network-credential exposure the "No TLS"
note below describes, since there's no network segment for the
`Authorization: Bearer` key to cross at all. Pair it with `ac_server.py
--unix-socket PATH` (see "Server side" below). Plain `host:port` TCP
keeps working exactly as before — this is an additional option, not a
replacement. See `THREAT_MODEL.md`'s "Unix-domain-socket transport"
note for how this changes the accepted deployment surface (filesystem
permissions on the socket become the trust boundary instead of network
exposure).

**Server side.** Stdlib-only Python (`http.server` + `sqlite3`, zero
third-party dependencies) with two separate bearer-token tiers:

```
POST /report            report-key   -- what the daemon uses
POST /ban               admin-key    -- {client_id, reason}
POST /unban              admin-key   -- {client_id}
GET  /banned/<id>        admin-key   -- what a game server would call
GET  /reports/<id>       admin-key   -- raw reports for a human to review
                         (`?limit=`/`?offset=` page newest-first, capped
                         at 1000 rows per response; bad values get 400)
```

```
AC_SERVER_REPORT_KEY=<report-key> AC_SERVER_ADMIN_KEY=<admin-key> \
    ./server/ac_server.py --host 127.0.0.1 --port 8787 --db ac_server.db
```

Both keys are required at startup — it refuses to run with no auth
configured rather than defaulting to open. Client IDs are validated
against a bounded alnum/`.`/`_`/`-` pattern before touching the database;
report bodies are capped at 4 KiB.

Or, to listen on a Unix domain socket instead of TCP (`--host`/`--port`
are ignored when this is set) — the matching daemon-side setting is
`AC_REPORT_URL=unix:///path/to/socket` above:

```
AC_SERVER_REPORT_KEY=<report-key> AC_SERVER_ADMIN_KEY=<admin-key> \
    ./server/ac_server.py --unix-socket /run/anticheat/ac_server.sock --db ac_server.db
```

The socket is created `0600` (owner-only, same reasoning as the DB
file's own permissions) unless `--unix-socket-mode`/`--unix-socket-group`
say otherwise (e.g. `0660` plus a daemon-only group, so a
different-user daemon can connect — widening lets every member of that
group reach the socket), and a stale socket file left behind by a
previous run is unlinked before binding — "stale" is checked, not
assumed: binding refuses to touch the path at all if something's still
listening on it, or if it exists and isn't a socket. That said, `0600`
on the socket file itself only stops someone from opening it — it can't
stop someone who can already write to the socket's *parent directory*
from deleting or replacing the path out from under the server before it
binds. Put the socket in a directory only the server's own user (or
root) can write to, e.g. the `/run/anticheat/` shown above with the
service's own user as owner. `--rate-limit`/`--rate-window` still apply
to every request, but per-source-IP granularity doesn't mean much for a
local socket — every connection over it shares one fixed rate bucket and
is recorded with `source_addr: "unix"` instead of a real peer address,
since there's no per-peer network address to key on; `--trust-proxy`
(below) is a TCP-only concept and is rejected outright alongside
`--unix-socket` — trusting a client-supplied header here would just let
that client forge its own `source_addr`.

**Reports never auto-ban.** A report is a client-side daemon's unverified
claim about itself, running on the exact machine a cheat author controls —
it can be wrong, or spoofed, or replayed by someone probing for false
positives. Accumulated reports are for a human to review (`GET
/reports/<id>`) before deciding to `POST /ban`; auto-banning on
unverified client input would turn a bug or a spoofed report into a
banned real player, which is a worse failure mode than a slower
human-in-the-loop pipeline. This mirrors the same design instinct as
`--hash --save` never auto-creating baselines above.

**Rate limited.** Every endpoint (not just `/report`) is limited per
source IP — `--rate-limit`/`--rate-window`, default 60 requests per 60s —
so a compromised or misbehaving client can't flood the ingestion pipeline
or the SQLite DB, and an attacker can't freely hammer `/banned/<id>` to
enumerate client IDs or brute-force the admin key. It's a simple
fixed-window counter (allows a brief double-rate burst right at a window
boundary), not built for distributed scale — enough to bound abuse
against a single small process, which is the deployment this targets.

**Push-notified, paged review.** Every accepted report is logged to
stderr (one line) and, with `--report-webhook-url`, POSTed as JSON to
that URL by a background thread -- the push signal for the human
reviewer, who otherwise learns about new reports only by polling. The
webhook never blocks ingestion: a bounded queue (`--notify-queue-size`,
default 1000) drops and counts payloads under sustained backpressure
rather than stalling the report path, and a dead endpoint only logs.
Stored rows are trimmed oldest-first on every insert:
`--max-reports-per-client` (default 1000) bounds one `client_id`, and
`--max-total-reports` (default 100000) bounds the whole table across
all `client_id`s -- the per-client cap alone can't stop someone
minting new IDs from growing the SQLite file without bound (either cap
is disabled with 0). Pages freed by those trims are reclaimed by a
VACUUM cadence (`--vacuum-interval`, default 1000 trimming inserts,
only once at least 100 freelist pages are reclaimable; 0 disables)
instead of on every insert. The listing
endpoint pages newest-first via `?limit=`/`?offset=` so history past
the most recent 200 rows stays reachable through the API.

**No TLS.** This is plain HTTP, meant for localhost/LAN or behind a
reverse proxy that terminates TLS for anything reachable over an
untrusted network — not a hardened, internet-facing service as shipped.
That's a real gap for a production deployment, not an oversight papered
over: this is the minimal version of the pipeline, not the finished one.
If you do put it behind a reverse proxy, pass `--trust-proxy` plus at
least one `--trusted-proxy-cidr` naming only that proxy (e.g.
`--trusted-proxy-cidr 10.0.0.5/32` for one proxy host) so the rate
limiter and the `source_addr` recorded on every report use the real
client IP (the last, proxy-authored hop of `X-Forwarded-For`) instead of
the proxy's own address. Keep the range as small as possible: every
reachable peer inside it can forge `X-Forwarded-For` outright, so a
broad subnet shared with untrusted clients defeats the allowlist.
`--trust-proxy` without a CIDR refuses to start, and a peer outside the
CIDRs falls back to the raw TCP peer -- off by default, since trusting
that header from anything other than a proxy you control would let a
client spoof both. If the daemon and server are co-located on the same
host, `--unix-socket` (above) sidesteps this gap entirely instead of
working around it — see `THREAT_MODEL.md`'s Unix-domain-socket note.

**Fails closed, not silently.** An uncaught exception in a request
handler (a real disk-full or locked-database error, not just a bad
request) returns a clean `500`, not a dropped connection with no
response — and a client disconnecting mid-response is handled quietly
rather than logged as if it were a bug. `SIGTERM` (what `systemd stop`
and most orchestrators send by default) triggers the same clean shutdown
as Ctrl-C already did; previously only `SIGINT` was handled; and
`SIGTERM`'s default disposition would have hard-killed the process with
no Python cleanup at all.

**Deployment (systemd).** `server/ac_server.service` is a ready-to-copy
unit — dedicated non-root user, `Restart=on-failure`, and a handful of
standard systemd sandboxing directives (`ProtectSystem=strict`,
`NoNewPrivileges=true`, etc. — the process only ever touches its own DB
file and the network). It relies on the `SIGTERM` handling above for a
clean stop/restart, so no `KillSignal=` override is needed. See the
comment block at the top of the file for the install steps.

The `hypranticheat-server` package (see `packaging/`) installs the same unit
without those steps. It is disabled until you set the keys in
`/etc/anticheat/ac_server.env` and run `systemctl enable --now ac_server`.
Its script is `/usr/lib/hypranticheat-server/ac_server.py` and its database
is in `/var/lib/hypranticheat-server/`; use those paths in an `ExecStart=`
override, e.g. to add `--trust-proxy`.

To move from a manual install to the package, install the package, then run
the commands below before you start its service. The old unit in
`/etc/systemd/system` would otherwise be used instead of the package's, and
the package starts with an empty database. Your keys in
`/etc/anticheat/ac_server.env` still apply: if the package manager asks, keep
your version. You need the `sqlite3` CLI. Look up the `--db` path the old
service uses with `systemctl cat ac_server`, and if it isn't
`/var/lib/anticheat/ac_server.db`, change that path in the commands. Without a
`--db`, it is `ac_server.db`. Write a relative path as an absolute one: it
starts at the unit's `WorkingDirectory`, which is `/var/lib/anticheat` in the
unit from this repository.

The copy replaces any database the package already has. Removing the package
doesn't delete its database, so if you used the package before, check for one
and save it first, to look up bans that are only in there:

```sh
if sudo test ! -e /root/ac_server.before-move.db; then
  sudo sqlite3 /var/lib/hypranticheat-server/ac_server.db ".backup /root/ac_server.before-move.db"
else
  echo "Not saved, so don't go on: if /root/ac_server.before-move.db exists, rename it, then run this again" >&2
  false
fi
```

The commands are chained so that a failed copy leaves the old unit in place.
The last step but one moves that unit to `/root/ac_server.service.manual`, so
any settings you changed in it aren't lost.

The first two commands change nothing, and stop the rest if it isn't safe to go
on. If `/etc/systemd/system/ac_server.service` doesn't exist, the move has
already been done: don't run this again, as it would replace the package's
database with the old one. If that file does exist, but so does
`/root/ac_server.service.manual` from an earlier move, rename the copy in
`/root` and run the block again:

```sh
sudo test -f /etc/systemd/system/ac_server.service &&
sudo test ! -e /root/ac_server.service.manual &&
sudo test -f /var/lib/anticheat/ac_server.db &&
sudo systemctl disable --now ac_server &&
sudo install -d -m 0700 -o anticheat -g anticheat /var/lib/hypranticheat-server &&
sudo sqlite3 /var/lib/anticheat/ac_server.db ".backup /var/lib/hypranticheat-server/ac_server.db" &&
sudo chown anticheat:anticheat /var/lib/hypranticheat-server/ac_server.db &&
sudo mv /etc/systemd/system/ac_server.service /root/ac_server.service.manual &&
sudo systemctl daemon-reload
```

If a command fails, don't go on to the steps below. If it was the last one, the
old unit has already been moved, so put it back first:

```sh
sudo mv /root/ac_server.service.manual /etc/systemd/system/ac_server.service &&
sudo systemctl daemon-reload
```

Then start the old service again with `sudo systemctl enable --now ac_server`,
fix the cause, and run this block of commands again. Don't repeat the command
before it: the package's database may by now be a copy of the old one, and would
overwrite the one you saved.

If you had edited the old unit itself, e.g. its `--host` or `--port`, put those
settings in an override with `sudo systemctl edit ac_server`. The package's
unit has the defaults, so without this the server only listens on
`127.0.0.1:8787`. To change `ExecStart=`, put an empty `ExecStart=` line before
the new one, and use the package's script and `--db` paths, given above.

If you have overrides in `/etc/systemd/system/ac_server.service.d/`, change
the script and `--db` paths in them to the package's, given above, and run
`sudo systemctl daemon-reload` again.

If your settings put a `--unix-socket` in `/var/lib/anticheat`, move it: the
package's unit can't write there. Add `RuntimeDirectory=ac_server` under
`[Service]` in the override, which makes systemd create `/run/ac_server` for the
server, and use `--unix-socket /run/ac_server/ac_server.sock`. Don't put it in
`/var/lib/hypranticheat-server`, which only root and the server can enter. Then
change `AC_REPORT_URL` in the socket's clients and restart them once the server
runs.

Finally, run `sudo systemctl enable --now ac_server`. Also change any scheduled
backup to the package's command under "Backups" below, or it will keep copying
the old database.

**TLS.** There's no TLS in `ac_server.py` itself (see "No TLS" above) —
put a reverse proxy in front for anything beyond localhost/LAN and pass
`--trust-proxy` with `--trusted-proxy-cidr` covering that proxy, so rate
limiting and each report's recorded `source_addr` reflect the real client
rather than the proxy. A minimal Caddy config
(automatic cert via Let's Encrypt):

```caddy
ac.example.com {
    reverse_proxy 127.0.0.1:8787
}
```

or nginx, terminating TLS and forwarding with `X-Forwarded-For` appended
(the default behavior of `proxy_add_x_forwarded_for`, which `--trust-proxy`
depends on — see `_client_ip()`'s handling of the header's *last* hop):

```nginx
server {
    listen 443 ssl;
    server_name ac.example.com;
    ssl_certificate     /etc/letsencrypt/live/ac.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/ac.example.com/privkey.pem;

    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }
}
```

**Key rotation.** `--report-key`/`--admin-key` (and their `AC_SERVER_*`
env-var equivalents) are static for the life of the process — there's no
way to change them without a restart. To avoid a hard cutover where every
daemon and admin client must be updated in lockstep with the server, each
tier also accepts one additional "-old" key (`--report-key-old`/
`--admin-key-old`, or `AC_SERVER_REPORT_KEY_OLD`/`AC_SERVER_ADMIN_KEY_OLD`)
during a rotation window. This is *not* zero-downtime in the connection
sense: `ac_server.service` is a plain `Type=simple` unit with no socket
activation, so `systemctl restart` still stops the listener before
starting the replacement — a request arriving in that gap is refused or
times out like any other brief service restart, same as restarting for
any other reason. What the "-old" key avoids is a *coordinated* cutover:

1. Restart with the *new* key as `--report-key`/`--admin-key` and the
   *current* (about-to-be-retired) key as `--report-key-old`/
   `--admin-key-old`. Both are accepted during this window.
2. Roll every daemon (`AC_REPORT_KEY`) and admin client over to the new
   key.
3. Restart once more without the `-old` flags to finish the rotation.

A key can never be valid for both tiers at once, `-old` included — the
server refuses to start if e.g. `--report-key-old` collides with
`--admin-key` (see the startup check next to `report_keys & admin_keys`).

**Backups.** The `bans` table is the one piece of state that actually
matters operationally (`reports` is useful history but not
authoritative). SQLite's own online backup handles this without stopping
the server, using the external `sqlite3` CLI (a separate package on most
distros — it's not a Python dependency and isn't installed just because
`ac_server.py` imports the stdlib `sqlite3` module). For a manual install:

```sh
sudo install -d -m 0700 -o anticheat -g anticheat /var/lib/anticheat/backups
sudo -u anticheat sqlite3 /var/lib/anticheat/ac_server.db ".backup /var/lib/anticheat/backups/ac_server-$(date +%F).db"
```

For the `hypranticheat-server` package (removing or purging it leaves
`/var/lib/hypranticheat-server` in place, bans and reports included; delete
that directory yourself if you no longer need the data):

```sh
sudo install -d -m 0700 -o anticheat -g anticheat /var/backups/hypranticheat-server
sudo -u anticheat sqlite3 /var/lib/hypranticheat-server/ac_server.db ".backup /var/backups/hypranticheat-server/ac_server-$(date +%F).db"
```

The backup directory must exist before the first run — `.backup` fails
with "unable to open database file" if its parent directory is missing,
it won't create one. Run the `sqlite3` line as the `anticheat` user (or
root) from cron/a systemd timer
once the directory's in place; WAL mode (already enabled — see
`Store._connect()`) means this doesn't block concurrent reads/writes
while it runs. In a crontab, write the date as
`$(date +\%F)`: cron ends the command at a `%` without a backslash.

`server/test_server.sh` exercises the full server (report → review → ban
→ query → unban → query) with no root and no kernel module, and CI runs
it on every push. `test.sh`'s baseline-tamper check additionally starts a
real `ac_server.py` instance and confirms the daemon's report actually
arrives over real HTTP — proof the two sides' wire format agrees, not
just that each compiles.

None of that runs under sustained concurrent load, though, which is what
`server/test_ratelimiter_unit.py` (fast, every push — proves
`RateLimiter._buckets` actually shrinks after `_prune()` runs rather than
growing one entry per distinct source IP forever) and
`server/stress_test.sh` (slower — `$STRESS_CONCURRENCY` workers hammering
`/report` in parallel for `$STRESS_DURATION` seconds, confirming every
successful report lands durably in the DB and the server stays responsive
throughout) cover instead. The latter runs nightly
(`.github/workflows/stress.yml`), not on every push — `STRESS_DURATION=1800
STRESS_CONCURRENCY=50 ./server/stress_test.sh` for a longer soak locally.

## Build

**x86-64 only.** The kernel module hooks `__x64_sys_*`/`__ia32_sys_*` kprobe
symbols specifically, CI only builds/tests against `ARCH=x86_64` kernel trees,
and nothing here has been ported or tested on ARM64 or any other
architecture. This is a stated scope boundary, not an oversight yet to be
noticed as a bug report — porting is unscoped work (see `THREAT_MODEL.md`).

Requires a C compiler for the userspace daemon. The kernel module additionally
needs kernel headers for a kernel **>= 6.12** (it uses `sized_strscpy`, the
`_noprof` allocators, `for_class_mod_mem_type`, and maple-tree VMA iteration);
build it against the headers of the kernel you intend to load it on. The
Makefile auto-detects a clang/LLVM-built kernel (as on Arch/CachyOS) and builds
with the same toolchain.

```sh
make              # builds anticheat.ko + anticheat binary
make daemon       # userspace only
make module       # module only
make test-mock    # run the CLI against the userspace mock (no root needed)
```

### No-root testing: the userspace mock

`make test-mock` (or `./test/mock_test.sh`) runs the entire daemon CLI
against a userspace stand-in for the kernel module:

```sh
LD_PRELOAD=test/libmock_anticheat.so ./anticheat status
```

`test/mock_anticheat.c` intercepts `open`/`ioctl`/`geteuid` via
`LD_PRELOAD` and implements the same ioctl ABI, so every command — status,
protect/list/unprotect, VMA scan, SHA-256 baselines, syscall integrity
(clean **and** compromised), hidden-module detection, events, lock/unlock,
and the monitoring daemon (including graceful SIGTERM shutdown) — is
exercised end-to-end without a kernel module or root. State persists across
CLI invocations in `$AC_MOCK_STATE`; `AC_MOCK_HOOKED=1` simulates a hooked
syscall table, `AC_MOCK_ATTACK=1` simulates a ptrace attack. The mock
always injects one `hidden_rootkit` module to exercise the hidden-module
path.

The mock is a development tool only — it never loads code into the kernel.

### ioctl fuzzing

`make ioctl-fuzz` builds `test/ioctl_fuzz`. Run `./test/ioctl_fuzz` to
hammer every `AC_IOCTL_*` command with malformed sizes, boundary values, and
null/unmapped/wild pointers — the actual attack surface any local
process holding an open fd to `/dev/anticheat` can reach (`ac_ioctl()`'s
own per-call `CAP_SYS_ADMIN` recheck already covers who's allowed to
hold that fd at all — see `priv_drop_test.c` — this is about what a
process that legitimately has it can throw at the interface itself):

```sh
./test/ioctl_fuzz [iterations-per-command] [seed]   # seed always printed, for reproducing a run
```

**Two very different things this can be run against, and they prove
different things:**

- **The mock** — proves the *harness* is correct (calling conventions,
  exercises every ioctl, doesn't crash from its own bugs) and needs no
  root:

  ```sh
  LD_PRELOAD=test/libmock_anticheat.so AC_MOCK_ROOT=1 \
      IOCTL_FUZZ_SAFE_POINTERS_ONLY=1 ./test/ioctl_fuzz
  ```

  `AC_MOCK_ROOT=1` is the same privilege-simulation flag `test-mock`
  above needs — without it the mock's own capability check rejects every
  call before fuzzing even starts. `IOCTL_FUZZ_SAFE_POINTERS_ONLY=1` is
  required here specifically: the mock is plain userspace code with none
  of the kernel's own `copy_from_user()`/`access_ok()` protecting it, so
  a NULL/unmapped/wild pointer crashes the *mock* itself, not the module
  under test; that variant only means something with a real kernel on
  the other end. CI runs exactly this (mock, safe-pointers-only) on
  every push — a dry run, not a kernel-robustness check.
- **A real loaded module, as root** — this is the run that actually
  matters, full pointer-corruption fuzzing included:

  ```sh
  sudo insmod ./anticheat.ko
  sudo ./test/ioctl_fuzz
  ```

  The harness's own exit code only reflects whether *userspace* survived
  — a crashed kernel doesn't necessarily crash the calling process
  cleanly enough to be caught here at all. Check `dmesg` during/after the
  run for any oops, `WARNING`, or lockdep splat; a clean exit with no
  kernel-log findings is the actual pass condition, not just the process
  returning 0. This exact run — root, a real loaded module, no
  `IOCTL_FUZZ_SAFE_POINTERS_ONLY` — is also automated nightly under KASAN
  and lockdep instrumentation; see "KASAN + lockdep boot testing" below.

### parser fuzzing

Separate from the ioctl harness above, `test/fuzz/` holds libFuzzer
harnesses (ASan + UBSan, no privileges needed) for the three parsers
that consume attacker-influenced bytes in the privileged daemon core:
the Vulkan manifest JSON extractors (both the monolithic and the #34
worker paths), the environ parser, and the ELF symbol parser. Needs
clang:

```sh
make fuzz-manifest fuzz-environ fuzz-elf fuzz-elf-seed
./test/fuzz_manifest test/fuzz/corpus/manifest -dict=test/fuzz/manifest.dict -max_total_time=60 -max_len=65536
```

CI runs each harness for about 20 seconds per push (~1 minute total);
`.github/workflows/fuzz.yml` runs each for 10 minutes nightly with the
corpus persisted across runs via cache. See `test/fuzz/README.md` for
seed corpora, budgets, and crash triage.

### KASAN + lockdep boot testing

`.github/workflows/kasan-boot.yml` runs `scripts/kasan_boot_test.sh`
nightly and on-demand (`workflow_dispatch`): it builds a linux-6.12
kernel with `CONFIG_KASAN`/`CONFIG_LOCKDEP`/`CONFIG_PROVE_LOCKING`
enabled, boots it in a VM via [virtme-ng](https://github.com/arighi/virtme-ng),
`insmod`s the real `anticheat.ko`, runs the daemon CLI through a basic
smoke sequence, then runs the real ioctl fuzz harness above (full
pointer-corruption fuzzing, no safe-pointers-only) against the real
`/dev/anticheat`. The job captures the VM's console output (which
includes the kernel's own printk/dmesg stream) to a log; it fails if
the in-VM script never reaches its own completion marker (boot, insmod,
or one of the CLI/fuzz steps crashed or hung partway through), if the
module loaded `[DEGRADED]` or its load-time self-test didn't pass, or if that
captured log shows a KASAN report, a lockdep splat, or any
oops/warning/general-protection-fault — the same "watch the kernel log,
not the exit code" pass condition as the manual real run above, just
automated, instrumented, and with the additional completion check.

This is nightly, not part of `ci.yml`'s per-push jobs, deliberately:
building a full instrumented kernel and booting it in a VM takes
minutes, and GitHub-hosted runners don't officially or reliably offer
`/dev/kvm` — a per-push gate on that would risk being slow and flaky
rather than a real quality bar. Run it locally the same way CI does:

```sh
./scripts/kasan_boot_test.sh
```

Needs a Linux host (ideally with `/dev/kvm` — falls back to much slower
QEMU/TCG software emulation without it), `virtme-ng`
(`pipx install virtme-ng`, or `pip install virtme-ng` in a venv — recent
distros mark the system Python as externally-managed), `qemu-system-x86`,
and the same kernel build deps the `module` CI job uses (`bc flex bison
libelf-dev libssl-dev dwarves`).

### Load / use

```sh
sudo insmod ./anticheat.ko        # or: sudo modprobe anticheat (after install)
sudo ./anticheat status
sudo ./anticheat protect --pid $(pgrep -x mygame)
sudo ./anticheat scan --pid <pid> --hash --save
sudo ./anticheat start            # run the monitor
```

`sudo make install` installs the binary to `/usr/local/sbin` and the module
to `/lib/modules/$(uname -r)/extra/`.

Where the `anticheat` binary ends up depends on how you installed it:

| Method | Binary | Module |
|---|---|---|
| `make` (development, not installed) | `./anticheat` | `./anticheat.ko` |
| `sudo make install` | `/usr/local/sbin/anticheat` | `/lib/modules/$(uname -r)/extra/` |
| Debian, Fedora, AUR packages | `/usr/bin/anticheat` | built by DKMS (`-dkms` package) |
| `make install-deck` | `~/.local/share/anticheat/bin/anticheat` | `~/.local/share/anticheat/anticheat.ko` |
| `scripts/dkms-install.sh` | not installed (module only) | built by DKMS |

The commands above, `test.sh`, `diag.sh` and `TROUBLESHOOTING.md` use
`./anticheat`, a build in the repository root. With an installed copy, run
`anticheat` or its full path instead.

### Automatic rebuild on kernel updates + Secure Boot (DKMS)

`make install` puts a static build in place; it does **not** survive the
next kernel upgrade, and it won't load at all under Secure Boot without a
signature. For a normal desktop distro, use DKMS instead:

```sh
sudo ./scripts/dkms-install.sh
```

This registers the module with DKMS, which rebuilds it automatically every
time a new kernel package is installed. It also installs a small
`/etc/dkms/framework.conf.d/anticheat.conf` fragment that points DKMS's
*built-in* Secure Boot signing at a self-generated Machine Owner Key under
`/var/lib/anticheat/mok/` (DKMS signs every build with it automatically from
then on — no custom signing script needed). The *first* build on a machine
with Secure Boot enabled will ask you to reboot once and approve the key in
the firmware's blue "MOK Management" screen — that's a UEFI requirement (no
software can auto-approve a new trusted key, by design) and only happens
once per machine, not per kernel update.

**Arch Linux / AUR:** `packaging/aur/` has a `hypranticheat`/
`hypranticheat-dkms` split-package `PKGBUILD` that does the same DKMS +
MOK setup as `scripts/dkms-install.sh`, wired into `pacman`'s own
`post_install`/`post_upgrade`/`pre_remove` hooks instead of a manual
script run — see `packaging/aur/README.md`.

**Debian 13+ / Ubuntu LTS (24.04 with the HWE kernel, 26.04):**
`packaging/debian/` is a `debian/` control directory
(stage it as `debian/` at the repo root to build — see
`packaging/debian/README.md`) producing the same `hypranticheat`/
`hypranticheat-dkms` split, with the DKMS + MOK setup wired into
`postinst`/`prerm` maintainer scripts. Not uploaded to the Debian
archive — build a local `.deb` with `dpkg-buildpackage`.

**Fedora / RPM:** `packaging/fedora/hypranticheat.spec` is a standard
`rpmbuild` spec producing the same split, with the DKMS + MOK setup in
`%post`/`%preun` scriptlets — see `packaging/fedora/README.md`.

All three also build `hypranticheat-server`, the report server (see
"Deployment" above). `.github/workflows/packaging.yml` builds, installs and
removes every package in containers on each pull request; loading the
module and real Secure Boot enrollment are not tested there.

If the kernel headers were missing at install time, DKMS builds the module
later, and with it the signing key. To enroll the key after that, run
`sudo /usr/lib/hypranticheat/dkms-helper.sh enroll-mok`. A kernel built
without module signing gets an unsigned module and no key is created. Without
a key, the command does nothing.

### SteamOS / Steam Deck / other immutable distros

`/lib/modules` and `/usr` are read-only on SteamOS and get replaced
wholesale on every OTA update, so neither `make install` nor DKMS's
kernel-postinst rebuild hook applies there. Use:

```sh
make install-deck        # installs under ~/.local/share/anticheat
sudo insmod ~/.local/share/anticheat/anticheat.ko
```

This has to be rebuilt and reloaded manually after a SteamOS update (there
is no on-device header package for DKMS to rebuild against); see the
project notes on CI-prebuilding a `.ko` per SteamOS kernel release if you
need this to survive updates unattended.

## Live test

```sh
sudo ./test.sh
```

This loads the module, protects a victim `sleep` process, verifies fork
inheritance, attempts a `strace -p` attach (must be denied), runs scans and
baselines, and verifies lock/unlock semantics.

If a live test (or normal use) ever ends in a crash or hang instead of a
clean result, see `TROUBLESHOOTING.md` for how to recognize it, keep the
module from loading again, and collect enough information to file a
useful bug report.

## Continuous integration

`.github/workflows/ci.yml` runs two jobs on every push / PR:

1. **Userspace**: `make ci` rebuilds the daemon and mock with
   `-Wall -Wextra -Werror` (zero warnings required) and runs the full mock
test suite — every CLI command, the compromised-syscall-table simulation, the
hidden-module simulation, and the monitoring daemon — with no kernel module
and no root. A separate CI step (not part of `make ci` itself) then runs a
`test/ioctl_fuzz` dry run against the mock
(`IOCTL_FUZZ_SAFE_POINTERS_ONLY=1` — see "ioctl fuzzing" above for why), and
another checks the shell scripts with `shellcheck`.
2. **Kernel module**: fetches a pinned linux-6.12 LTS source tree, prepares
   it (`defconfig` + `scripts` + `modules_prepare`), and builds `anticheat.ko`
   against it. Because a prepared tree has no `Module.symvers`, CI synthesizes
   one from the object's undefined symbols (`KBUILD_EXTRA_SYMBOLS`) so the
   final modpost link succeeds; this is a compile smoke test — real load-time
   symbol resolution is validated on a live kernel (see `diag.sh`). The
   resulting `.ko` is uploaded as a build artifact. The same job also runs
   `sparse` (`make C=2`, Kbuild's built-in static-analysis integration,
   reusing the already-prepared tree — no separate fetch) over
   `anticheat_module.c` and fails the build on any finding; the first-ever
   run against this module came back completely clean, so this holds a
   real, verified baseline rather than a hoped-for one.

Separately, `.github/workflows/kasan-boot.yml` runs
`scripts/kasan_boot_test.sh` nightly (plus on-demand via
`workflow_dispatch`) — same "real but heavy, don't gate every push"
treatment `stress.yml` gets: a full KASAN+lockdep kernel build and VM
boot takes minutes, not seconds, and GitHub-hosted runners don't
reliably offer `/dev/kvm`. See "KASAN + lockdep boot testing" above.

To run the same userspace checks locally: `make ci`.

## Design notes & limitations

See [`THREAT_MODEL.md`](THREAT_MODEL.md) for the adversary this defends
against, what's explicitly out of scope, and what "production-ready"
claims today — a single-place compilation of the per-feature limitations
below plus the ones documented earlier in this file (render-hook blind
spots, LD_PRELOAD/Vulkan-layer heuristics, the ban pipeline's no-auto-ban
design).

- **Heuristic, not provably secure.** A determined rootkit with kernel
  privileges can defeat any in-band detector. This tool is defense-in-depth:
  it raises the cost and detects the *typical* hook points.
- The syscall-entry range check treats "inside `[_stext, _etext)` and
  outside all modules" as legit, and on its own can't see a hook that
  redirects within core kernel text (e.g., sys_read → sys_write). The
  boot-time handler-address baseline (`AC_EV_SYSCALL_REDIRECT`, see #63)
  closes most of that gap for a redirect installed *after* the module
  loads, but not against an adversary who already has kernel-write
  privilege equal to or greater than the module's own — such an attacker
  can patch the in-kernel baseline (`ac_syscall_baseline[]`) the same way
  it can patch the table itself, and a redirect already present *before*
  the module's baseline snapshot at load time is captured as normal,
  never flagged. See THREAT_MODEL.md's "Within-core-kernel-text
  redirects" note.
  If the `_stext`/`_etext` kprobe lookups are unavailable (they are section
  labels and not always probe-able), the module derives the text bounds
  from the syscall table entries themselves and falls back to a ±64 MB
  window around a known handler — both cover all legitimate handlers.
- After it has loaded, the module runs a short self-test of the parts that
  would report "clean" if they were broken: the module walk accepts a real
  module, a known syscall handler counts as core text while module code
  doesn't, and every syscall handler has a baseline. Each failure is logged,
  sent to the daemon as a `module loaded DEGRADED: self-test failed: ...`
  event, and marks the `loaded (...)` line with `[DEGRADED]`, like a missing
  probe or syscall table does.
- Kernel addresses are KASLR-randomized at boot; kprobe lookups return
  *runtime* addresses, so the table scan uses the live image (no hardcoded
  vmlinux offsets). On x86-64 with IBT the kprobe reports the ftrace call
  site (4 bytes after the `endbr64`), while the syscall table stores the
  symbol start — the module detects `endbr64` (0xf3 0x0f 0x1e 0xfa) and
  normalizes before scanning.
- The `__x64_sys_*`/`__ia32_sys_*` wrappers receive `struct pt_regs *` in
  `%rdi` and unpack the syscall arguments from that frame, so the ptrace
  kprobe reads/rewrites the request in the frame (`args->di`), not in the
  kprobe's own `regs` (which holds the frame pointer).
- The module-list walk races with concurrent module load/unload
  (`module_mutex` is not exported). It is safe (single pass, preemption
  disabled, hard-capped at 1024 entries) but a worst-case snapshot may
  contain a torn entry or miss a module being unloaded at that instant.
- `ac_policy` is read-only at runtime (module param, mode 0600): bit 0 = kill
  ptrace/process_vm offenders (default on). Use
  `sudo insmod anticheat.ko ac_policy=0` to log-and-deny only.
- `lock` pins the module globally, not per-fd: the pin intentionally survives
  the locking process exiting or crashing (that is the point of the panic
  button). If the locking daemon crashes or is killed without unlocking,
  run `sudo ./anticheat unlock` from any privileged shell — it balances the
  global count and releases the reference so `rmmod` succeeds again.
- `CAP_SYS_ADMIN` is rechecked on every ioctl, not just at `open()` — a
  process that opens the device privileged and later drops privileges (a
  normal pattern), or one that receives the fd via `SCM_RIGHTS` or an
  inherited `exec()`, does not retain access once it's no longer
  privileged. `test/priv_drop_test.c` proves this directly: it opens the
  device as root, drops all privileges on the same process while keeping
  the fd open, and confirms the next ioctl is rejected with `-EPERM`
  (`sudo ./test.sh` runs it as part of the live suite).
- ptrace denial works on the standard `__x64_sys_ptrace` /
  `__ia32_compat_sys_ptrace` entries (and `__x64_compat_sys_ptrace` for
  the x32 ABI); `process_vm_readv`/`process_vm_writev`
  are covered too, via their
  own native/ia32 kprobes (see "ptrace denial" above). A cheat reaching
  process memory through some other kernel path entirely (not `ptrace(2)`
  or `process_vm_{read,write}v`) is still out of scope for v1.
- Protected pids are matched via the caller's pid namespace by default:
  `protect --pid N` resolves `N` as seen by the daemon itself (normally the
  host/init namespace). This is already correct, with no extra flags, for
  the common case of a sandboxed/containerized game (e.g. Steam's
  pressure-vessel/bwrap) — `/proc` viewed from the daemon's ancestor
  namespace already shows host-visible pids for descendant-namespace
  tasks, and `protect --comm NAME` matches on that view directly. The
  remaining gap is narrower: when a caller only has a *raw in-namespace*
  pid number (no usable comm), `protect --pid N --ns-of REFPID` resolves
  `N` within the pid namespace that host-pid `REFPID` lives in, given any
  other host-resolvable pid known to be in that same namespace as a
  reference point. Prefer `--comm` when a comm name is available; reach
  for `--ns-of` only when it isn't.
- kprobes require `CONFIG_KPROBES` / `CONFIG_KALLSYMS_ALL` (both enabled on
  this kernel). If a probe cannot be registered the module still loads and
  logs the limitation.
- Anonymous-executable detection (`AC_EV_ANON_EXEC`) flags *presence*, not
  *content* — it has no signature scanning and cannot tell injected shellcode
  from a legitimate JIT engine (V8, .NET, JVM) mapping freshly-generated
  machine code the same way. The baseline-delta design (alert only on
  growth after a pid is first observed) keeps `vdso`/`vvar` quiet, but a
  JIT-heavy protected process will still show a legitimately growing count
  over its lifetime — this is a detection *signal* to correlate with other
  evidence, not a standalone verdict. `protect --pid N --jit` (or `--comm
  NAME --jit`) marks a specific protected pid as a known JIT-using binary
  at protect time — per-pid, not by comm name or path, since either of
  those could be spoofed by a cheat process to gain immunity, while
  `protect` itself already requires `CAP_SYS_ADMIN`. Growth on an
  allowlisted pid is still logged (at `LOG_WARNING`, mirroring how
  LD_PRELOAD/Vulkan-layer detection avoids the ban pipeline below), just
  not auto-reported — it's a signal an operator can still see, not one
  that gets silently dropped. Fork inheritance extends this the same way
  it already extends protection itself: a JIT-marked process's children
  inherit the flag too.
- Self-protection (the daemon registers its own pid on startup) only stops
  ptrace-based attacks, via the same kprobe hook everything else uses. It
  does not stop `SIGKILL` from a root-privileged attacker — nothing in this
  design can, without a much larger effort to hide/harden the daemon process
  itself, which brings its own detection-evasion tradeoffs.
- `vmcheck`'s CPUID/DMI hypervisor detection can be defeated outright by a
  hypervisor deliberately configured to hide both signatures (VMware's
  `hypervisor.cpuid.v0 = FALSE`, VirtualBox's equivalent, KVM/QEMU CPUID
  masking, and QEMU's `-smbios` flag for the DMI side) — a fundamental
  limit of any hypervisor-presence check, not a gap more engineering
  closes.

## Files

```
Makefile                 build (module + daemon + mock), install/uninstall
README.md                this file
THREAT_MODEL.md          adversary, explicit non-goals, production-readiness status
TROUBLESHOOTING.md       crash/panic recovery, blacklisting, filing a bug report
RELEASING.md             versioning scheme + release checklist
LICENSE-MIT              MIT license text (project is dual-licensed: MIT OR GPL-2.0-only)
LICENSE-GPL              GPL-2.0 license text
packaging/aur/           AUR PKGBUILD (hypranticheat, -dkms and -server split package)
packaging/debian/        debian/ control dir for a .deb (same split package)
packaging/fedora/        rpmbuild .spec for an .rpm (same split package)
packaging/server/        files shared by the three hypranticheat-server packages
.github/workflows/ci.yml CI: userspace build + mock suite, module smoke build
.github/workflows/packaging.yml  CI: scripts/packaging-smoke.sh for each distribution
test.sh                  end-to-end live test (root)
diag.sh                  root diagnostics (dmesg, discovery, module walk)
test/mock_anticheat.c    LD_PRELOAD mock of /dev/anticheat (no-root tests)
test/mock_test.sh        mock test suite: `make test-mock`
test/priv_drop_test.c    live test: proves ac_ioctl() rechecks CAP_SYS_ADMIN
                         (root, real module -- run via test.sh)
test/render_hook_test.c  live test: self-hooks vkQueuePresentKHR or (given
                         args) glXSwapBuffers, proves `scan --check-hooks`
                         detects it (root, real module -- run via test.sh)
test/mount_ns_probe.c    live test: proves render-hook detection resolves a
                         target's real mount-namespace view of a path, not
                         the host's (root, real module -- run via test.sh)
test/thread_exit_migration_test.c  live test: leader thread exits via
                         pthread_exit() while a worker thread lives on,
                         proves the registry entry migrates instead of
                         dropping protection (root, real module -- run
                         via test.sh)
test/ioctl_fuzz.c        fuzzes every AC_IOCTL_* (malformed sizes, bad
                         pointers): `make ioctl-fuzz` -- mock dry run
                         no-root/CI, full run needs root + a real module
scripts/dkms-helper.sh   DKMS install + Secure Boot enrollment steps shared by
                         dkms-install.sh and the packages
scripts/packaging-smoke.sh  builds, lints, installs and removes the packages
                         in a throwaway container
scripts/kasan_boot_test.sh  boots a KASAN+lockdep kernel in a VM, insmods
                         the real module, runs the real ioctl_fuzz above
                         against it -- nightly + on-demand, see README
src/anticheat.h          shared ioctl ABI
src/anticheat_module.c   the kernel module
src/anticheat_daemon.c   userspace daemon + CLI
src/ac_worker.{c,h}      sandboxed parser-worker lifecycle (privsep, #34)
src/sha256.{c,h}         SHA-256 for integrity baselines
server/ac_server.py      ban-pipeline server: report ingestion + ban lookup
server/ac_server.service systemd unit for ac_server.py (see "Deployment" above)
server/test_server.sh    server test suite (no root): `./server/test_server.sh`
server/test_ratelimiter_unit.py  fast RateLimiter bucket-pruning unit test (no root, no network)
server/stress_test.sh    sustained concurrent load test (no root): `./server/stress_test.sh`
```

## Security & ethics

This is defensive security software. Use it only on systems you own or are
authorised to protect. It does not contain any code to bypass, disable, or
defeat other protections.
