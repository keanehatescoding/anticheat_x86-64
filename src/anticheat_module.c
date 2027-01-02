// SPDX-License-Identifier: MIT OR GPL-2.0-only
/*
 * anticheat_module.c — kernel-mode anticheat engine.
 *
 * Defensive security instrumentation only.  Provides:
 *
 *  1. Syscall-table discovery + integrity checking (detects syscall hooks
 *     pointing outside the core kernel text, i.e. classic rootkits), plus a
 *     boot-time checksum of every handler address that also catches an
 *     in-text redirect (e.g. sys_read -> sys_write), which the range check
 *     alone can't see (see #63).
 *  2. Kernel module enumeration (userspace cross-checks /proc/modules to
 *     detect modules hidden from procfs).
 *  3. Protected process registry; protection is inherited by forked children.
 *  4. ptrace interception: attach/debug requests against protected processes
 *     are neutralised (request argument rewritten to an invalid value, so
 *     the syscall fails with -EIO and has no side effects) and, per policy,
 *     the offending tracer is SIGKILLed from a workqueue. process_vm_readv/
 *     writev against a protected process -- the standard ptrace-free way to
 *     read/write another process's memory -- gets the same treatment (pid
 *     argument rewritten to -1, so the syscall fails with -ESRCH before
 *     touching the target's memory).
 *  5. execve / exit monitoring of protected processes (kprobes).
 *  6. VMA-level memory scanning (RWX "code cave" detection, plus anonymous
 *     executable mappings -- catches the write-then-mprotect(R-X) injection
 *     pattern that RWX-only detection misses).
 *  7. Event ring buffer consumed by the userspace daemon via ioctls.
 *
 * All symbol resolution is done through kprobes (kallsyms_lookup_name is not
 * exported on modern kernels); nothing relies on /proc/kallsyms content.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/compat.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/miscdevice.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/signal.h>
#include <linux/sched/task.h>
#include <linux/pid.h>
#include <linux/pid_namespace.h>
#include <linux/mm.h>
#include <linux/mmap_lock.h>
#include <linux/mmu_notifier.h>
#include <linux/vmalloc.h>
#include <linux/kprobes.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/wait.h>
#include <linux/jiffies.h>
#include <linux/string.h>
#include <linux/dcache.h>
#include <linux/version.h>
#include <linux/timekeeping.h>
#include <linux/completion.h>
#include <linux/workqueue.h>
#include <linux/mempool.h>
#include <linux/cred.h>
#include <linux/capability.h>
#include <linux/user_namespace.h>
#include <linux/ptrace.h>
#include <linux/err.h>
#include <linux/bitops.h>
#include <linux/rcupdate.h>
#include <linux/linkage.h>
#include <asm/ibt.h>
#include <asm/unistd.h>

#include "anticheat.h"
#include "sha256.h"

#if (NSEC_PER_SEC % USER_HZ) != 0
#error "SCAN_BEGIN starttime requires NSEC_PER_SEC % USER_HZ == 0"
#endif

#ifndef __NR_syscalls
# define __NR_syscalls 512
#endif

/* forward declarations */
static void ac_emit(unsigned int type, int pid, const char *comm,
                    const char *fmt, ...);
/* Kernels that have WQ_PERCPU (6.17 and later) want it, or WQ_UNBOUND, named:
 * newer ones print a WARNING (which taints the kernel, and panics it with
 * panic_on_warn) if neither is, and later ones then pick WQ_UNBOUND. Older
 * ones are per-CPU without a flag. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 17, 0)
#define AC_WQ_PERCPU WQ_PERCPU
#else
#define AC_WQ_PERCPU 0
#endif

/* Defined in the kill-from-workqueue section below; the mm-registration
 * deferral in the protected-process registry (see AC_PROT_RESERVED and
 * ac_schedule_prot_add()/ac_schedule_prot_rekey() further down) needs it
 * declared this early since it queues work from kprobe/kretprobe context
 * too, for the same reason ac_schedule_kill() does. */
static struct workqueue_struct *ac_wq;

/* Backing pool for struct ac_prot_add_req (fork-inherit/exec-rekey
 * registration, further down), which is allocated from kprobe/kretprobe
 * (atomic) context. A plain kmalloc(GFP_ATOMIC) there can fail under
 * memory pressure, and silently dropping such a request isn't just a
 * missed event -- it leaves a should-be-protected mm unregistered, so the
 * ptrace/process_vm defenses would let an attacker through.
 * mempool_alloc() falls back to a small pre-reserved pool instead of
 * returning NULL there, the standard kernel pattern for atomic-context
 * allocations that must not fail. Sized to AC_PROT_MAX: that many
 * concurrent in-flight requests already implies as many address spaces
 * are mid-transition, which is the same order of magnitude the registry
 * itself is bounded to.
 *
 * The registry's other deferred-work item -- the mmu_notifier cleanup for
 * an organically-exited mm -- deliberately has no pool of its own: its
 * work_struct is embedded directly in the registry slot it cleans up, so
 * it cannot fail to be queued at all. See ac_prot_entry.release_work. */
static mempool_t *ac_prot_add_pool;
static mempool_t *ac_kill_pool;
static atomic_t ac_kill_dropped = ATOMIC_INIT(0);

/* ------------------------------------------------------------------ */
/* safe kernel reads/writes                                            */
/* ------------------------------------------------------------------ */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 13, 0)
# define ac_kread(dst, src, n) copy_from_kernel_nofault((dst), (src), (n))
#else
# include <asm/uaccess.h>
# define ac_kread(dst, src, n) probe_kernel_read((dst), (src), (n))
#endif

/* copy_to_kernel_nofault() -- the write-side twin of copy_from_kernel_
 * nofault() that ac_kread() above wraps -- is not EXPORT_SYMBOL'd on
 * every kernel this module targets (confirmed missing from this build's
 * own symbol table), so it can't be called from a module. The only write
 * this file ever needs through a nofault path is a single register-sized
 * slot in a kprobe'd pt_regs frame (see ac_ptrace_pre()/ac_process_vm_
 * pre()'s neutralisation writes), so rebuild just that with the same
 * __put_kernel_nofault()/arch_put_kernel_nofault() building block
 * copy_to_kernel_nofault() itself is implemented with -- header-inline,
 * so no export is required. */
static inline int ac_kwrite_long(void *dst, unsigned long val)
{
    __put_kernel_nofault(dst, &val, unsigned long, ac_kwrite_long_fault);
    return 0;
ac_kwrite_long_fault:
    return -EFAULT;
}
/* Synchronous fail-closed override for the syscall-deny kprobes below.
 *
 * ac_schedule_kill() only queues a work item: the probed syscall resumes
 * with its original arguments long before the worker sends SIGKILL, and a
 * mempool-exhausted queue_work() may never send it at all. So whenever a
 * neutralisation write fails -- meaning the syscall would otherwise run
 * un-denied -- the pre-handler must also stop the probed function itself
 * from executing, synchronously, before returning.
 *
 * At function entry (the probed first instruction hasn't run, so no frame
 * of ours exists yet and the stack top still holds the caller's return
 * address) that is: stash the error in %rax, point %rip at a bare `ret`,
 * and return non-zero from the pre-handler so kprobes skips
 * single-stepping. The `ret` pops the caller's return address itself, so
 * from the caller's (do_syscall_64's) point of view this is
 * indistinguishable from the probed wrapper returning the error itself.
 *
 * %rsp is deliberately left alone -- the same shape as the kernel's own
 * override_function_with_return(). Popping the return address by hand
 * (regs->ip = *sp; regs->sp += 8) only works for an int3 kprobe, whose
 * exception return restores the whole frame. With CONFIG_KPROBES_ON_FTRACE
 * a probe at a function's entry sits on its __fentry__ site and runs from
 * ftrace_regs_caller, which honours a changed regs->ip but never reloads
 * %rsp from pt_regs: the return address would stay on the stack and the
 * caller would resume 8 bytes off (#28). A `ret` stub is correct on both
 * paths. Register writes only, so it is safe in atomic kprobe context;
 * unlike override_function_with_return() it does not depend on
 * CONFIG_FUNCTION_ERROR_INJECTION (a no-op stub when that is off).
 *
 * NOTE: kprobes ignores a regs->ip change + non-zero return while the
 * probe is jump-optimized, so every probe whose pre-handler can take this
 * path carries the empty ac_probe_post() below: a probe with a
 * post_handler is never optimized, keeping this override honored. */
void ac_ret_stub(void);
/* Hand-written rather than an empty C function: nothing may run between
 * the override and the `ret` that could clobber %rax (ftrace/KCOV/KCSAN
 * entry hooks would). ASM_RET is whatever return sequence this kernel's
 * mitigations require. */
asm(
"	.pushsection .text, \"ax\"\n"
"	.type ac_ret_stub, @function\n"
"ac_ret_stub:\n\t"
	ASM_ENDBR
	ASM_RET
"\n"
"	.size ac_ret_stub, .-ac_ret_stub\n"
"	.popsection\n"
);

static void ac_skip_syscall(struct pt_regs *regs, long err)
{
    regs_set_return_value(regs, (unsigned long)err);
    regs->ip = (unsigned long)&ac_ret_stub;
}

/* Empty on purpose -- see ac_skip_syscall's NOTE. A post_handler never
 * even fires on the override path (a non-zero pre-handler return
 * suppresses it); its only job is to keep the probe unoptimized. */
static void ac_probe_post(struct kprobe *p, struct pt_regs *regs,
                          unsigned long flags)
{
}

/* ------------------------------------------------------------------ */
/* policy / parameters                                                 */
/* ------------------------------------------------------------------ */
/* Both parameters are mode 0600 -- writable at runtime through
 * /sys/module/anticheat/parameters/. The sysfs store side is a plain
 * write inside the param machinery, which this module doesn't control
 * and can't lock against, so every read here goes through READ_ONCE():
 * it makes the load a single, non-repeated access instead of something
 * the compiler is free to refetch or split.
 *
 * That matters most for ac_policy, which gates a security decision. A
 * plain read lets the compiler reload it between uses, so a single
 * logical "should this offender be killed" answer could be computed from
 * two different values of the parameter within one probe invocation --
 * e.g. reported as killed while no kill was queued. READ_ONCE() pins one
 * value per decision. Which side of a concurrent sysfs write a given
 * probe lands on is still unordered, and deliberately so: an operator
 * flipping policy mid-attack has no expectation about the exact call it
 * takes effect on, only that every call uses one coherent value. */
static unsigned int ac_policy = 0x1;   /* bit0: SIGKILL a process that attacks a
                                         * protected proc via ptrace or
                                         * process_vm_readv/writev */
module_param(ac_policy, uint, 0600);
MODULE_PARM_DESC(ac_policy, "policy bitmask: bit0 = kill ptrace/process_vm offenders");

static bool ac_verbose = true;
module_param(ac_verbose, bool, 0600);
MODULE_PARM_DESC(ac_verbose, "print extra diagnostics");

/* ------------------------------------------------------------------ */
/* symbol resolution via kprobes                                       */
/* ------------------------------------------------------------------ */
/* sleeps — do not call with spinlock held */
static unsigned long ac_lookup(const char *name)
{
    struct kprobe kp = { .symbol_name = name };
    unsigned long addr = 0;

    might_sleep();

    if (register_kprobe(&kp) == 0) {
        addr = (unsigned long)kp.addr;
        unregister_kprobe(&kp);
    }
    return addr;
}

/* Normalize a kprobe-reported address to the start of the function.
 * On x86-64 with IBT + fentry the kprobe lands on the ftrace call site,
 * i.e. 4 bytes after the endbr64, whereas the syscall table stores the
 * symbol start (the endbr64 itself).  Detect endbr64 (0xf3 0x0f 0x1e 0xfa)
 * right before the address and step back; on kernels without that layout
 * the address is already the function start. */
static unsigned long ac_normalize_func(unsigned long addr)
{
    unsigned int insn;

    if (!addr)
        return 0;
    if (addr < 4)
        return addr;
    if (ac_kread(&insn, (void *)(addr - 4), sizeof(insn)) == 0 &&
        insn == 0xfa1e0ff3)   /* endbr64, little-endian */
        return addr - 4;
    return addr;
}

static unsigned long ac_stext;
static unsigned long ac_etext;
static unsigned long ac_text_end;   /* upper bound for "core kernel text" */
/* True while ac_text_end holds the generous fixed-size guess below rather
 * than a real _etext/_sinittext address. Only the guess may be replaced by
 * ac_derive_bounds()' tighter, table-derived bound -- a resolved symbol is
 * authoritative and is never overridden. */
static bool ac_text_end_guessed;

static bool ac_entry_bad(unsigned long e);   /* fwd decl */
static unsigned long ac_anchor;   /* fwd decl (tentative; defined below) */
static bool ac_module_sane(const struct module *m);   /* fwd decl */

static void ac_resolve_text_bounds(void)
{
    ac_stext = ac_lookup("_stext");
    if (!ac_stext)
        ac_stext = ac_lookup("_text");
    ac_etext = ac_lookup("_etext");
    if (!ac_etext)
        ac_etext = ac_lookup("_sinittext");

    if (ac_etext) {
        ac_text_end = ac_etext;
    } else if (ac_stext) {
        /* _etext/_sinittext weren't kprobe-able but _stext was. 512 MB is
         * far wider than any real kernel image, so this bound alone
         * classifies a good deal of .rodata/.data/.bss as "core kernel
         * text" -- a syscall entry repointed into kernel *data* (a
         * writable trampoline, say) would pass the range check. It is
         * only a placeholder until ac_derive_bounds() can replace it with
         * something derived from the located table; see ac_text_end_guessed. */
        ac_text_end = ac_stext + 0x20000000UL;   /* generous image bound */
        ac_text_end_guessed = true;
    }
}

/* ------------------------------------------------------------------ */
/* module list walking (kernel-internal list; module_mutex is not      */
/* exported, so we walk under rcu_read_lock() instead — the same       */
/* protection the kernel's own is_module_address()/is_module_text_     */
/* address() use for this exact list).                                 */
/*                                                                      */
/* This is a real liveness guarantee, not best-effort: module unload   */
/* (kernel/module/main.c: free_module()) does list_del_rcu() followed  */
/* by synchronize_rcu() *before* freeing the module's core memory      */
/* (which is where `struct module` itself lives). Holding rcu_read_    */
/* lock() across the walk means that free can't complete until this    */
/* reader leaves the critical section, so a `struct module *` handed   */
/* out by list_for_each_entry_rcu() here is guaranteed live for as     */
/* long as we hold the lock -- no UAF, no generation-counter retry     */
/* loop needed. list_for_each_entry_rcu() (vs. plain list_for_each_    */
/* entry()) additionally pairs with the list's own list_add_rcu()/     */
/* list_del_rcu() writers via rcu_dereference(), so the ->next         */
/* pointers themselves are read safely too, not just the memory they   */
/* point at.                                                            */
/*                                                                      */
/* The walk has to start somewhere, and the only list node this module  */
/* can name is its own (the kernel's `modules` head isn't exported).    */
/* list_for_each_entry_rcu(m, &THIS_MODULE->list, list) treats that     */
/* node as the list *head*, so it visits every other module but never   */
/* THIS_MODULE itself -- the anticheat module was missing from its own  */
/* MODS and module-range snapshots (#28). ac_for_each_module_rcu()      */
/* visits THIS_MODULE first and then the rest of the ring.              */
/* ------------------------------------------------------------------ */
static struct module *ac_next_module_rcu(struct module *m)
{
    m = list_entry_rcu(m->list.next, struct module, list);
    return m == THIS_MODULE ? NULL : m;
}

#define ac_for_each_module_rcu(m) \
    for ((m) = THIS_MODULE; (m); (m) = ac_next_module_rcu(m))

static bool ac_addr_in_module(unsigned long addr)
{
    struct module *m;
    bool found = false;

    rcu_read_lock();
    ac_for_each_module_rcu(m) {
        if (ac_module_sane(m) && within_module_core(addr, m)) {
            found = true;
            break;
        }
    }
    rcu_read_unlock();
    return found;
}

/* ------------------------------------------------------------------ */
/* module-core range snapshot for the syscall check below (#16).       */
/*                                                                      */
/* ac_check_syscalls() classifies up to __NR_syscalls (512) table      */
/* entries, and each classification used to walk the whole module list  */
/* via ac_addr_in_module() above -- up to 512 RCU walks per check,     */
/* serialized behind ac_syscall_check_lock, with no cond_resched().    */
/* Instead, snapshot every live module's core ranges once per check    */
/* and classify entries against that. Every core mem type is stored    */
/* (TEXT/DATA/RODATA/RO_AFTER_INIT, the same set within_module_core()  */
/* checks in the walk this replaces) -- a TEXT-only snapshot would     */
/* miss handlers pointing into a module's core data/rodata. The        */
/* snapshot holds only address bounds (no struct module pointers), so  */
/* unlike the live walk it can't go stale in a way that risks a UAF -- */
/* the worst a racing load/unload can do is misclassify one entry for  */
/* one poll, the same staleness the per-entry walk already had. When   */
/* the snapshot can't be taken (allocation failure, or more ranges     */
/* than the cap so the snapshot would be incomplete), the caller falls */
/* back to the live per-entry walk, i.e. pre-#16 behavior.             */
/* ------------------------------------------------------------------ */
struct ac_mod_range {
    unsigned long start;
    unsigned long end;   /* exclusive */
};

/* Returns the number of ranges stored in *out (kvmalloc'd, caller      */
/* kvfree()s; *out is NULL with a 0 return when no snapshot could be   */
/* taken).                                                              */
static unsigned int ac_snapshot_mod_ranges(struct ac_mod_range **out)
{
    struct ac_mod_range *ranges;
    struct module *m;
    unsigned int n = 0, cap = AC_MAX_MODS * MOD_MEM_NUM_TYPES;
    bool truncated = false;

    *out = NULL;
    ranges = kvmalloc_array(cap, sizeof(*ranges), GFP_KERNEL);
    if (!ranges)
        return 0;
    rcu_read_lock();
    ac_for_each_module_rcu(m) {
        if (!ac_module_sane(m))
            continue;
        for_class_mod_mem_type(type, core) {
            unsigned long base = (unsigned long)m->mem[type].base;
            unsigned long size = m->mem[type].size;

            /* Per-range bogus-entry guard, same 1 GiB bound as
             * ac_module_sane()'s TEXT check: within_module_mem_type()
             * uses addr - base < size, so a torn base/size pair here
             * would make one range claim every address. */
            if (!base || !size || size > 0x40000000UL)
                continue;
            if (n >= cap) {
                /* Array is full and another live range exists: the
                 * snapshot would be incomplete. Flag it and stop; the
                 * caller falls back to the live walk. Testing the flag
                 * (not n == cap) keeps a snapshot that exactly fills
                 * the array, which is complete. */
                truncated = true;
                break;
            }
            ranges[n].start = base;
            ranges[n].end = base + size;
            n++;
        }
        if (truncated)
            break;
    }
    rcu_read_unlock();
    if (truncated) {
        /* Potentially incomplete: discard rather than risk treating an
         * address inside an unlisted module range as core text. */
        kvfree(ranges);
        return 0;
    }
    *out = ranges;
    return n;
}

static bool ac_addr_in_ranges(unsigned long addr,
                              const struct ac_mod_range *ranges,
                              unsigned int n)
{
    unsigned int i;

    for (i = 0; i < n; i++) {
        if (addr >= ranges[i].start && addr < ranges[i].end)
            return true;
    }
    return false;
}

static bool ac_in_core_text_snapshot(unsigned long addr,
                                     const struct ac_mod_range *ranges,
                                     unsigned int n)
{
    if (!ac_stext || !ac_text_end)
        return false;
    if (addr < ac_stext || addr >= ac_text_end)
        return false;
    if (ac_addr_in_ranges(addr, ranges, n))
        return false;
    return true;
}

static bool ac_plausible_handler_snapshot(unsigned long e,
                                          unsigned long anchor,
                                          const struct ac_mod_range *ranges,
                                          unsigned int n)
{
    if (!e)
        return false;
    if (ac_addr_in_ranges(e, ranges, n))
        return false;
    return e > anchor - 0x4000000UL && e < anchor + 0x4000000UL;
}

/* Snapshot-aware entry classification for ac_check_syscalls(). A NULL   */
/* ranges (snapshot unavailable) falls back to the live per-entry walk  */
/* in ac_entry_bad().                                                    */
static bool ac_entry_bad_snapshot(unsigned long e,
                                  const struct ac_mod_range *ranges,
                                  unsigned int n)
{
    if (!ranges)
        return ac_entry_bad(e);
    if (ac_stext && ac_text_end)
        return !ac_in_core_text_snapshot(e, ranges, n);
    return !ac_plausible_handler_snapshot(e, ac_anchor, ranges, n);
}

static bool ac_in_core_text(unsigned long addr)
{
    if (!ac_stext || !ac_text_end)
        return false;
    if (addr < ac_stext || addr >= ac_text_end)
        return false;
    if (ac_addr_in_module(addr))
        return false;
    return true;
}

static unsigned long ac_anchor;   /* known-good syscall handler (read) */

/* Bounds-free handler sanity check: the address must live outside every
 * loaded module and within a sane window around a known-good handler.
 * (Exact _stext/_etext are preferred when kprobe-able, but are section
 * labels and may not be; this window is the fallback.) */
static bool ac_plausible_handler(unsigned long e, unsigned long anchor)
{
    if (!e)
        return false;
    if (ac_addr_in_module(e))
        return false;
    return e > anchor - 0x4000000UL && e < anchor + 0x4000000UL;
}

static bool ac_entry_bad(unsigned long e)
{
    if (ac_stext && ac_text_end)
        return !ac_in_core_text(e);
    return !ac_plausible_handler(e, ac_anchor);
}

/* ------------------------------------------------------------------ */
/* syscall table discovery                                             */
/* ------------------------------------------------------------------ */
static unsigned long ac_syscall_table;

/*
 * Locate sys_call_table without kallsyms_lookup_name:
 *  - resolve __x64_sys_read/__x64_sys_write handler addresses via kprobes,
 *  - scan the kernel image for an 8-byte slot equal to the read handler,
 *  - verify the write handler sits at table[__NR_write] and that most
 *    entries are real core-text handlers (distinguishes the main table
 *    from e.g. the x32 table, which reuses the same handlers sparsely).
 */
static bool ac_table_plausible(unsigned long base, unsigned long anchor)
{
    unsigned int i, valid = 0;

    for (i = 0; i < __NR_syscalls; i++) {
        unsigned long e = 0;

        if (ac_kread(&e, (void *)(base + i * sizeof(e)), sizeof(e)))
            continue;
        if (!e)
            continue;
        if (ac_plausible_handler(e, anchor) && ++valid >= 400)
            return true;
    }
    if (READ_ONCE(ac_verbose))
        pr_info("plausibility for base=0x%lx: valid=%u\n", base, valid);
    return valid >= 400;
}

/* Once the table is found, derive core-text bounds from its (plausible)
 * entries so the integrity check can classify entries even when the
 * _stext/_etext kprobe lookups failed. */
static void ac_derive_bounds(unsigned long base, unsigned long anchor)
{
    unsigned int i;
    unsigned long lo = 0, hi = 0;

    for (i = 0; i < __NR_syscalls; i++) {
        unsigned long e = 0;

        if (ac_kread(&e, (void *)(base + i * sizeof(e)), sizeof(e)))
            continue;
        if (!ac_plausible_handler(e, anchor))
            continue;
        if (!lo || e < lo)
            lo = e;
        if (e > hi)
            hi = e;
    }
    if (lo && hi) {
        /* hi is the highest handler actually accepted above, and every
         * consumer of ac_text_end treats it as exclusive (addr >=
         * ac_text_end is out of range). Round up from hi + 1, not hi: a
         * 2 MB-aligned hi would otherwise round to itself, putting the very
         * handler that established the bound outside the text range and
         * making it a candidate to be reported as hooked. */
        unsigned long derived_end = (hi + 1 + 0x1FFFFFUL) & ~0x1FFFFFUL; /* 2 MB up */

        if (!ac_stext)
            ac_stext = lo & ~0x1FFFFFUL;                 /* 2 MB round down */
        if (!ac_text_end) {
            ac_text_end = derived_end;
        } else if (ac_text_end_guessed && derived_end != ac_text_end) {
            /* Only _stext resolved, so ac_text_end is the 512 MB
             * placeholder rather than a real section address. It is a
             * guess, so the table-derived bound supersedes it in both
             * directions -- keeping the guess in either direction is
             * strictly worse than trusting what the scan just observed.
             *
             * Narrowing is the case that matters in practice: it stops
             * the placeholder from vouching for hundreds of megabytes of
             * non-text image that a redirected entry could be pointed at.
             * Every legitimate entry in the table just scanned is <= hi
             * by construction, so it cannot reclassify a genuine handler
             * as hooked.
             *
             * Widening is about correctness rather than strength. If a
             * handler we just accepted sits at or past the placeholder,
             * the placeholder is demonstrably too small, and keeping it
             * would make ac_in_core_text() report that genuine handler as
             * hooked on every subsequent check. The widened bound still
             * only covers addresses up to the highest handler actually
             * observed, which ac_plausible_handler() already clamps to
             * anchor +/- 64 MB -- it cannot run away.
             *
             * That second case is currently unreachable: the anchor is a
             * syscall handler inside text, so reaching the 512 MB
             * placeholder would need a kernel text section larger than
             * 448 MB. It is handled anyway rather than left to depend on
             * an undocumented relationship between two unrelated
             * constants, either of which a later change could move. */
            pr_info("replacing guessed text end 0x%lx -> 0x%lx (table-derived)\n",
                    ac_text_end, derived_end);
            ac_text_end = derived_end;
        }
        ac_text_end_guessed = false;
        pr_info("derived text bounds: stext=0x%lx end=0x%lx\n",
                ac_stext, ac_text_end);
    }
}

/* Yield every this many bytes of scanned image (power of two). */
#define AC_SCAN_RESCHED_BYTES 0x8000UL

/* How far past the scan's start the table may be. Without _etext the scan
 * starts inside .text, so this has to cover the rest of .text before it
 * reaches .rodata: a KASAN kernel has more than 50 MB of it. */
#define AC_SCAN_FORWARD_BYTES 0x8000000UL   /* 128 MB */

static unsigned long ac_find_syscall_table(void)
{
    unsigned long rh, wh, lo, hi, addr, base, v1, v2;

    rh = ac_normalize_func(ac_lookup("__x64_sys_read"));
    wh = ac_normalize_func(ac_lookup("__x64_sys_write"));
    if (READ_ONCE(ac_verbose))
        pr_info("lookup __x64_sys_read=0x%lx __x64_sys_write=0x%lx\n",
                rh, wh);
    if (!rh || !wh)
        return 0;

    if (!ac_stext && !ac_etext)
        pr_warn("text bounds unresolved (_stext/_etext not kprobe-able); "
                "using anchor-relative scan window around handler\n");

    /* Primary window: from the end of .text forward.  On x86-64 the table
     * lives in .rodata right after .text. Without _etext, start at the
     * read handler: it is in .text, so the table is still ahead of it. */
    lo = ac_etext ? ac_etext : rh;
    hi = lo + AC_SCAN_FORWARD_BYTES;
    if (READ_ONCE(ac_verbose))
        pr_info("table scan window [0x%lx, 0x%lx)\n", lo, hi);
    for (addr = lo; addr < hi; addr += sizeof(unsigned long)) {
        /* 128 MB / 8 = 16M iterations, each an ac_kread(), plus a 512-entry
         * plausibility scan per candidate. ac_init() is process context
         * with nothing held, so yield periodically rather than sitting in
         * one uninterruptible burst on a CONFIG_PREEMPT_NONE kernel --
         * same reasoning as the cond_resched() already in
         * ac_check_syscalls(), for a loop three orders of magnitude
         * longer. Every 4096 words keeps the check itself off the hot
         * path. */
        if ((addr & (AC_SCAN_RESCHED_BYTES - 1)) == 0)
            cond_resched();
        if (ac_kread(&v1, (void *)addr, sizeof(v1))) {
            /* Unmapped: the rest of this page is too. Go to its last word,
             * so a window that runs past the image takes one fault per page
             * instead of 512. */
            addr |= PAGE_SIZE - sizeof(unsigned long);
            continue;
        }
        if (v1 != rh)
            continue;
        base = addr - __NR_read * sizeof(unsigned long);
        if (ac_kread(&v2, (void *)(base + __NR_write * sizeof(unsigned long)),
                     sizeof(v2)))
            continue;
        if (READ_ONCE(ac_verbose))
            pr_info("candidate addr=0x%lx base=0x%lx v2=0x%lx\n",
                    addr, base, v2);
        if (v2 == wh && ac_table_plausible(base, rh)) {
            ac_anchor = rh;
            ac_derive_bounds(base, rh);
            return base;
        }
    }

    /* Fallback: backward scan from the read handler.  Rarely taken (the
     * table is normally right after .text), so mirror the forward window
     * rather than skimping on it: some layouts place the table below the
     * first handler. */
    for (addr = rh; addr > rh - 0x2000000UL; addr -= sizeof(unsigned long)) {
        if ((addr & (AC_SCAN_RESCHED_BYTES - 1)) == 0)
            cond_resched();   /* see the forward scan above */
        if (ac_kread(&v1, (void *)addr, sizeof(v1)))
            continue;
        if (v1 != rh)
            continue;
        base = addr - __NR_read * sizeof(unsigned long);
        if (ac_kread(&v2, (void *)(base + __NR_write * sizeof(unsigned long)),
                     sizeof(v2)))
            continue;
        if (READ_ONCE(ac_verbose))
            pr_info("fallback candidate addr=0x%lx base=0x%lx v2=0x%lx\n",
                    addr, base, v2);
        if (v2 == wh && ac_table_plausible(base, rh)) {
            ac_anchor = rh;
            ac_derive_bounds(base, rh);
            return base;
        }
    }
    return 0;
}

/* Per-slot "already reported" state so a persistent hook is emitted once
 * on the rising edge instead of on every AC_IOCTL_CHECK_SYSCALLS call
 * (the daemon polls this every 5s); see #52. */
static unsigned long ac_hooked_bitmap[BITS_TO_LONGS(__NR_syscalls)];

/* ------------------------------------------------------------------ */
/* boot-time syscall-handler-address baseline (#63)                    */
/*                                                                      */
/* The range check above (ac_entry_bad() / ac_hooked_bitmap) only ever */
/* asks "does this entry still point inside core kernel text" -- by    */
/* design it can't see a hook that redirects one in-text handler to    */
/* another (e.g. sys_read -> sys_write), which is explicitly out of    */
/* scope per THREAT_MODEL.md's "Within-core-kernel-text redirects"     */
/* note. This snapshot closes that specific gap: capture every         */
/* handler address once, at module load, checksum it, and on every     */
/* later check compare both the whole-table checksum and each          */
/* individual slot against that baseline. A slot whose address changed */
/* while still passing the core-text check is exactly the redirect     */
/* case the range check can't catch on its own.                        */
/* ------------------------------------------------------------------ */
static unsigned long ac_syscall_baseline[__NR_syscalls];
static char ac_syscall_baseline_hex[65];
static bool ac_syscall_baseline_ready;
/* Per-slot rising-edge state for AC_EV_SYSCALL_REDIRECT, same rationale
 * as ac_hooked_bitmap above (avoid re-emitting every 5s poll). */
static unsigned long ac_redirect_bitmap[BITS_TO_LONGS(__NR_syscalls)];
/* Set for slot i once ac_syscall_baseline[i] holds a value ac_kread()
 * actually returned for it (at boot, or backfilled below) -- including a
 * successful read of 0, which is why this is a separate bitmap rather
 * than just testing ac_syscall_baseline[i] for truthiness: a failed
 * read is also stored as 0, and the two must not be conflated (see
 * ac_check_syscalls()'s "read_ok" handling below). */
static unsigned long ac_baseline_captured[BITS_TO_LONGS(__NR_syscalls)];
/* Serializes ac_check_syscalls() below: AC_IOCTL_CHECK_SYSCALLS is called
 * with no per-fd state, so the periodic monitor-loop caller and an
 * on-demand `anticheat syscalls` caller (or several of the latter) can
 * run concurrently. Without this, two callers racing a slot whose boot
 * capture failed could each pass the "not yet captured" check and
 * backfill ac_syscall_baseline[i] from a different live read -- if an
 * attacker redirects that slot between the two reads, the redirected
 * address can win the race and become the trusted baseline. The lock
 * covers the whole read-backfill-hash-bitmap sequence per call, not just
 * the backfill, since ac_syscall_baseline_hex is rewritten in place and
 * an unlocked reader (out->baseline_sha256's strscpy()) could otherwise
 * observe it mid-update.
 */
static DEFINE_MUTEX(ac_syscall_check_lock);

/* Called once from ac_init(), after ac_syscall_table is located. A read
 * failure on any individual slot leaves that slot uncaptured (0, bit
 * clear in ac_baseline_captured) rather than aborting the whole
 * baseline -- ac_check_syscalls() below backfills such a slot from the
 * first later successful read, so a boot-time hiccup on one slot only
 * narrows (doesn't defeat) redirect detection for it. */
static void ac_capture_syscall_baseline(void)
{
    unsigned long base = ac_syscall_table;
    unsigned int i;

    if (!base)
        return;

    for (i = 0; i < __NR_syscalls; i++) {
        unsigned long e = 0;

        if (!ac_kread(&e, (void *)(base + i * sizeof(e)), sizeof(e)))
            __set_bit(i, ac_baseline_captured);   /* a successful read of
                                                     * 0 still counts */
        else
            e = 0;
        ac_syscall_baseline[i] = e;
    }
    ac_sha256_hex(ac_syscall_baseline, sizeof(ac_syscall_baseline),
                  ac_syscall_baseline_hex);
    ac_syscall_baseline_ready = true;
    if (READ_ONCE(ac_verbose))
        pr_info("syscall handler baseline captured: sha256=%s\n",
                ac_syscall_baseline_hex);
}

static int ac_check_syscalls(struct ac_syscall_check *out)
{
    unsigned long base = ac_syscall_table;
    unsigned int i, n_ranges = 0;
    struct ac_mod_range *ranges = NULL;
    ac_sha256_ctx hash;
    uint8_t digest[32];

    memset(out, 0, sizeof(*out));
    out->table_addr = base;
    if (!base)
        return -ENODEV;   /* table not located at load time; not an I/O fault */

    out->nr_syscalls = __NR_syscalls;
    out->baseline_ready = ac_syscall_baseline_ready;

    /* #16: one module-list walk per check, not one per slot. Taken before
     * the lock (GFP_KERNEL may sleep; the mutex is sleepable so this would
     * be legal under it too, but there is no reason to hold the lock for
     * the walk). A NULL snapshot falls back to the live per-entry walk
     * inside ac_entry_bad_snapshot(). */
    n_ranges = ac_snapshot_mod_ranges(&ranges);

    mutex_lock(&ac_syscall_check_lock);
    ac_sha256_init(&hash);
    for (i = 0; i < __NR_syscalls; i++) {
        unsigned long e = 0;
        bool bad, read_ok, have_baseline;

        cond_resched();   /* #16: up to 512 slots under one mutex */
        read_ok = !ac_kread(&e, (void *)(base + i * sizeof(e)), sizeof(e));
        have_baseline = ac_syscall_baseline_ready &&
                        test_bit(i, ac_baseline_captured);

        if (!read_ok) {
            /* Nothing was actually observed this round. 0 is itself a
             * value a slot could legitimately hold (see
             * ac_baseline_captured's comment), so hashing a fabricated 0
             * here would let a transient ac_kread() failure masquerade as
             * a real handler change and manufacture a false checksum-only
             * compromise report. Fall back to whatever's already trusted
             * for this slot instead, so an unobserved slot's contribution
             * to the whole-table hash reads as "unchanged". */
            e = have_baseline ? ac_syscall_baseline[i] : 0;
        }
        ac_sha256_update(&hash, &e, sizeof(e));

        if (!read_ok) {
            /* Leave ac_redirect_bitmap/ac_hooked_bitmap and the backfill
             * state exactly as they were -- clearing either here would
             * both hide a condition that's still there and, on the next
             * successful read of an unchanged-but-still-flagged slot,
             * re-trigger the event via the rising-edge checks below,
             * defeating the once-per-transition dedup. */
            continue;
        }

        if (ac_syscall_baseline_ready) {
            if (!have_baseline) {
                /* Boot-time capture never got a reading for this slot
                 * (ac_table_plausible() already validated hundreds of
                 * other entries, so this is a narrow per-slot hiccup, not
                 * a misidentified table). Adopt this first later reading
                 * -- including a legitimate 0 -- as the baseline now
                 * instead of leaving the slot permanently exempt from
                 * redirect detection; this only narrows, same as the
                 * already-accepted pre-snapshot-redirect gap in
                 * THREAT_MODEL.md, the window in which a redirect
                 * installed before the backfill would be captured as
                 * "normal". */
                ac_syscall_baseline[i] = e;
                __set_bit(i, ac_baseline_captured);
                ac_sha256_hex(ac_syscall_baseline, sizeof(ac_syscall_baseline),
                              ac_syscall_baseline_hex);
                clear_bit(i, ac_redirect_bitmap);
            } else if (e != ac_syscall_baseline[i]) {
                if (!ac_entry_bad_snapshot(e, ranges, n_ranges)) {
                    /* still inside core text but a different handler than
                     * what was there at boot -- the in-text-redirect case. */
                    out->redirected++;
                    if (!test_and_set_bit(i, ac_redirect_bitmap))
                        ac_emit(AC_EV_SYSCALL_REDIRECT, 0, "?",
                                "syscall[%u] handler changed 0x%lx -> 0x%lx (still core text)",
                                i, ac_syscall_baseline[i], e);
                } else {
                    clear_bit(i, ac_redirect_bitmap);
                }
            } else {
                clear_bit(i, ac_redirect_bitmap);
            }
        }

        if (!e)
            continue;
        out->total++;
        bad = ac_entry_bad_snapshot(e, ranges, n_ranges);
        if (bad) {
            out->non_text++;
            out->hooked++;
            if (!test_and_set_bit(i, ac_hooked_bitmap))
                ac_emit(AC_EV_SYSCALL_HOOK, 0, "?",
                        "syscall[%u] -> 0x%lx outside core kernel text", i, e);
        } else {
            clear_bit(i, ac_hooked_bitmap);
        }
    }
    if (ac_syscall_baseline_ready)
        strscpy(out->baseline_sha256, ac_syscall_baseline_hex,
                sizeof(out->baseline_sha256));   /* after the loop: reflects
                                                    * any backfill above */
    mutex_unlock(&ac_syscall_check_lock);
    kvfree(ranges);   /* NULL-safe; snapshot unused past the loop */
    ac_sha256_final(&hash, digest);
    ac_sha256_hex_digest(digest, out->current_sha256);
    out->checksum_mismatch = ac_syscall_baseline_ready &&
        strcmp(out->current_sha256, out->baseline_sha256) != 0;

    /* hooked isn't the only sign of compromise: redirected covers a
     * handler that's been repointed within core text (never left it, so
     * ac_entry_bad() alone can't see it), and checksum_mismatch covers
     * the whole-table hash diverging from the baseline even if no single
     * slot's per-slot classification caught it. Any of the three means
     * the table isn't in its expected state.
     *
     * Note: a slot whose live read failed this poll contributed its
     * trusted baseline value to the hash and skipped the counters, so
     * ok == 1 here means "nothing observed", not "everything verified".
     * Masking a compromise this way requires faulting a pinned
     * kernel-text page -- a kernel-privileged adversary, out of scope
     * per THREAT_MODEL.md -- and a single failure self-heals on the
     * next successful read, since the bitmaps above are preserved. */
    out->ok = (out->hooked == 0 && out->redirected == 0 &&
               !out->checksum_mismatch);
    return 0;
}

/* ------------------------------------------------------------------ */
/* event ring buffer                                                   */
/* ------------------------------------------------------------------ */
#define AC_RING_SIZE 256

static struct ac_event ac_ring[AC_RING_SIZE];
static unsigned int ac_ring_head, ac_ring_tail;
/* ac_ring_count and ac_dropped are written only under ac_ring_lock, but
 * both have one legitimate reader that deliberately runs without it:
 * GET_EVENTS' wait_event_interruptible_timeout() condition polls
 * ac_ring_count as a racy hint (the authoritative peek happens under the
 * lock afterwards), and AC_IOCTL_STATUS reports ac_dropped without taking
 * the lock for a single counter. Both readers already use READ_ONCE(); the
 * writes below use WRITE_ONCE() so the pairing is complete rather than
 * half-annotated -- an unmarked write against a marked read is exactly the
 * shape KCSAN flags, and it leaves the compiler free to split or
 * speculatively store the update. Readers that do hold ac_ring_lock stay
 * plain: the lock already orders them. */
static unsigned int ac_ring_count;
static DEFINE_SPINLOCK(ac_ring_lock);
static unsigned int ac_dropped;
static unsigned int ac_last_hook_count;
/* Monotonic count of events ever removed from the ring, by *any* means
 * (overflow eviction below, ac_drain_events(), or ac_commit_events()).
 * Lets ac_commit_events() tell "already removed by a racing eviction
 * since the matching ac_peek_events()" apart from "still present, safe
 * to remove" -- see the pairing's comment below for why a plain
 * remove-n-oldest is wrong. */
static u64 ac_ring_removed;
/* Serializes the whole peek -> copy_to_user() -> commit sequence for
 * AC_IOCTL_GET_EVENTS so two overlapping callers can't both peek the
 * same entries and then each independently decide it's safe to commit
 * them -- ac_ring_removed alone only protects against ac_emit()'s
 * eviction racing a single GET_EVENTS call, not two GET_EVENTS calls
 * racing each other. */
static DEFINE_MUTEX(ac_get_events_lock);
/* Woken any time ac_emit() pushes a new entry, so AC_IOCTL_GET_EVENTS can
 * block until the ring is actually non-empty instead of polling on a
 * fixed cadence (see the wait in its ioctl handler below). Only ever
 * used to wake blocked GET_EVENTS callers -- it carries no data of its
 * own, ac_ring_lock/ac_ring_count remain the source of truth. */
static DECLARE_WAIT_QUEUE_HEAD(ac_event_wq);

static void ac_emit(unsigned int type, int pid, const char *comm,
                    const char *fmt, ...)
{
    struct ac_event *ev;
    va_list args;
    unsigned long flags;

    spin_lock_irqsave(&ac_ring_lock, flags);
    if (ac_ring_count >= AC_RING_SIZE) {
        ac_ring_tail = (ac_ring_tail + 1) % AC_RING_SIZE;
        WRITE_ONCE(ac_ring_count, ac_ring_count - 1);
        WRITE_ONCE(ac_dropped, ac_dropped + 1);
        ac_ring_removed++;
    }
    ev = &ac_ring[ac_ring_head];
    memset(ev, 0, sizeof(*ev));
    ev->ts = ktime_get_real_fast_ns();
    ev->pid = pid;
    strscpy(ev->comm, comm ? comm : "?", sizeof(ev->comm));
    ev->type = type;
    va_start(args, fmt);
    vsnprintf(ev->data, sizeof(ev->data), fmt, args);
    va_end(args);
    ac_ring_head = (ac_ring_head + 1) % AC_RING_SIZE;
    WRITE_ONCE(ac_ring_count, ac_ring_count + 1);
    spin_unlock_irqrestore(&ac_ring_lock, flags);
    /* Outside the spinlock: wake_up_interruptible() takes its own lock
     * (the waitqueue's) and there is no ordering requirement that
     * requires holding ac_ring_lock across it -- a waiter that checks
     * ac_ring_count right after this event was already counted in will
     * always see it non-empty, whether it observes that before or after
     * this wake-up call. */
    wake_up_interruptible(&ac_event_wq);
}

/* Per-type rate limit for denial events (#89). Each denied ptrace or
 * process_vm_* call costs the caller nothing but a failed syscall, so a
 * loop of them (from many processes, so kill-on-deny doesn't stop it)
 * can fill the 256-entry ring and evict whatever else is in it -- the
 * once-per-transition AC_EV_SYSCALL_HOOK above all. Only the *event* is
 * limited: every call is still denied and the kill policy still
 * applies. The limit is global per type, not per caller, since an
 * attacker controls how many callers there are. Events suppressed in a
 * window are counted into one summary event, pushed when the next one
 * gets through; a flood that just stops leaves that summary unsent,
 * which is fine -- the burst that did get through already shows it. */
#define AC_DENY_EV_BURST  8     /* events per type per window */
#define AC_DENY_EV_WINDOW HZ

struct ac_deny_rl {
    unsigned long window_start;
    unsigned int  n;
    unsigned int  suppressed;
};
static struct ac_deny_rl ac_deny_rl_ptrace, ac_deny_rl_vm;
static DEFINE_SPINLOCK(ac_deny_rl_lock);

/* Returns true if the caller may emit its event. *suppressed is set to
 * the number of events dropped in the window that just closed (0 if
 * none, or if the window hasn't closed), for the caller to report. */
static bool ac_deny_event_allowed(struct ac_deny_rl *rl,
                                  unsigned int *suppressed)
{
    unsigned long flags;
    bool ok;

    *suppressed = 0;
    spin_lock_irqsave(&ac_deny_rl_lock, flags);
    if (!rl->n || time_after(jiffies, rl->window_start + AC_DENY_EV_WINDOW)) {
        *suppressed = rl->suppressed;
        rl->suppressed = 0;
        rl->n = 0;
        rl->window_start = jiffies;
    }
    ok = rl->n < AC_DENY_EV_BURST;
    if (ok)
        rl->n++;
    else
        rl->suppressed++;
    spin_unlock_irqrestore(&ac_deny_rl_lock, flags);
    return ok;
}

static int ac_drain_events(struct ac_event_list *out)
{
    unsigned long flags;

    spin_lock_irqsave(&ac_ring_lock, flags);
    if (out) {
        out->dropped = ac_dropped;
        out->count = 0;
    }
    while (ac_ring_count > 0 && (!out || out->count < AC_MAX_EVENTS)) {
        if (out)
            out->events[out->count++] = ac_ring[ac_ring_tail];
        ac_ring_tail = (ac_ring_tail + 1) % AC_RING_SIZE;
        WRITE_ONCE(ac_ring_count, ac_ring_count - 1);
        ac_ring_removed++;
    }
    spin_unlock_irqrestore(&ac_ring_lock, flags);
    return 0;
}

/* Copies up to AC_MAX_EVENTS oldest ring entries into *out without
 * removing them from the ring, and records the current ac_ring_removed
 * value in *removed_before. Paired with ac_commit_events() below so
 * AC_IOCTL_GET_EVENTS can copy_to_user() the snapshot first and only
 * remove entries from the ring once that copy actually lands -- a
 * copy_to_user() fault must not lose events that were never successfully
 * handed to userspace. Call only while holding ac_get_events_lock. */
static void ac_peek_events(struct ac_event_list *out, u64 *removed_before)
{
    unsigned long flags;
    unsigned int idx;

    spin_lock_irqsave(&ac_ring_lock, flags);
    out->dropped = ac_dropped;
    out->count = 0;
    *removed_before = ac_ring_removed;
    idx = ac_ring_tail;
    while (out->count < ac_ring_count && out->count < AC_MAX_EVENTS) {
        out->events[out->count] = ac_ring[idx];
        idx = (idx + 1) % AC_RING_SIZE;
        out->count++;
    }
    spin_unlock_irqrestore(&ac_ring_lock, flags);
}

/* Removes the `n` entries a prior ac_peek_events() returned, now that
 * the caller has safely copied them to userspace -- *not* simply "the
 * current n oldest entries", which would be wrong if ac_emit()'s
 * overflow eviction removed some of *our* peeked entries in the
 * meantime and then new, never-copied events were appended: naively
 * removing n-oldest-now would delete those new events instead. Using
 * removed_before (recorded at peek time) to compute how many of our own
 * n entries were already evicted lets this only ever remove entries
 * this call actually copied out. Call only while holding
 * ac_get_events_lock (serializes against another GET_EVENTS's
 * peek/commit; ac_ring_lock alone only orders against ac_emit()). */
static void ac_commit_events(unsigned int n, u64 removed_before)
{
    unsigned long flags;
    u64 removed_since;
    unsigned int to_remove;

    spin_lock_irqsave(&ac_ring_lock, flags);
    removed_since = ac_ring_removed - removed_before;
    to_remove = removed_since >= n ? 0 : n - (unsigned int)removed_since;
    if (to_remove > ac_ring_count)
        to_remove = ac_ring_count;
    ac_ring_tail = (ac_ring_tail + to_remove) % AC_RING_SIZE;
    WRITE_ONCE(ac_ring_count, ac_ring_count - to_remove);
    ac_ring_removed += to_remove;
    spin_unlock_irqrestore(&ac_ring_lock, flags);
}

/* ------------------------------------------------------------------ */
/* protected process registry (mm_struct-keyed; see #62 / discussion   */
/* #85 for why -- one entry per address space, torn down via an        */
/* mmu_notifier .release callback instead of tracking per-thread        */
/* task_struct exit/exec transitions.                                  */
/*                                                                      */
/* mmu_notifier_register()/_unregister() both sleep (they take          */
/* mm->mmap_lock internally), but registry mutations can also originate */
/* from kprobe/kretprobe handlers (ac_clone_ret(), the exec kretprobes  */
/* below), which run in atomic context -- same constraint documented on */
/* ac_schedule_kill() further down. Those paths never call the notifier */
/* functions directly: they hand off to ac_schedule_prot_add()/         */
/* ac_schedule_prot_rekey(), which defer the actual (un)registration to */
/* ac_wq and run in ordinary process context. AC_IOCTL_ADD_PROC/         */
/* DEL_PROC and module unload are already process context (ioctl        */
/* handler, ac_exit()), so they call ac_add_prot_mm()/ac_del_prot_mm()   */
/* synchronously.                                                       */
/* ------------------------------------------------------------------ */
#define AC_PROT_MAX 64

/* Placeholder for a slot that's in the middle of being claimed: the
 * table-scan-and-claim step (spinlock, can't sleep) and the actual
 * mmu_notifier_register() call (sleeps) can't happen atomically, so the
 * slot is marked with this sentinel while the lock is dropped for the
 * register() call, to stop a concurrent caller from claiming it too.
 * Never a real mm_struct pointer (kmalloc'd objects are never at this
 * address); every free-slot scan below naturally skips it since it's
 * neither NULL nor equal to any real mm pointer. The *dedupe* scan can't
 * just skip it the same way, though -- see .claiming below -- so it isn't
 * quite true that no special-casing is needed anywhere else. */
#define AC_PROT_RESERVED ((struct mm_struct *)1)

struct ac_prot_entry {
    struct mm_struct *mm;        /* NULL = free slot; see AC_PROT_RESERVED */
    struct mmu_notifier notifier;
    pid_t pid;                   /* display only, snapshot at register time */
    bool jit_allowed;
    /* Set under ac_prot_lock for the duration of an in-flight
     * mmu_notifier_unregister() call on this slot (ac_del_prot_mm(),
     * ac_clear_protected()) -- see those functions for why a slot can't
     * be treated as free/reusable just because .mm reads NULL or matches,
     * until that call has actually returned. */
    bool removing;
    /* Meaningful only while .mm == AC_PROT_RESERVED: the real mm this
     * slot is mid-registering for. AC_PROT_RESERVED itself carries no mm
     * identity, so without this a second ac_add_prot_mm() call for the
     * exact same mm -- e.g. two AC_IOCTL_ADD_PROC calls naming two
     * threads of one process, or one racing ac_prot_add_worker() after an
     * exec rekey -- can't see that a registration for it is already in
     * flight, and claims a second slot: two independent notifier
     * registrations for one address space, inflating ac_prot_count,
     * double-listing the pid, and leaving one still registered after
     * ac_del_prot_mm() stops at its first (and only known) match. */
    struct mm_struct *claiming;
    /* Meaningful only while .mm == AC_PROT_RESERVED: an
     * ac_del_prot_mm()/ac_clear_protected() call arrived for .claiming
     * while this slot's mmu_notifier_register() was still in flight, and
     * could not act on it -- the notifier isn't registered yet, so there
     * is nothing to unregister, and the slot doesn't match by .mm. Without
     * this flag that removal is simply lost: ac_add_prot_mm() goes on to
     * publish the entry moments later and the mm stays protected despite
     * an explicit, successful-looking AC_IOCTL_DEL_PROC. The claiming side
     * honours it right after register() returns (see ac_add_prot_mm()),
     * which is the only point at which the removal is actually
     * performable. */
    bool cancel;
    /* mmu_notifier cleanup for an organically-exited mm, deferred to
     * ac_wq -- embedded in the slot rather than allocated per request
     * (which is what this used to do, from GFP_ATOMIC, via a mempool).
     * An allocation failure there was unrecoverable: nothing else ever
     * calls mmu_notifier_unregister() for such a slot, so the mm_count
     * reference leaked permanently and .removing stayed set, pinning the
     * slot against reuse forever -- repeated failures could retire the
     * whole AC_PROT_MAX-entry registry. A slot has at most one release in
     * flight by construction (.removing, set before queueing and cleared
     * only by the worker, blocks every path that could start another), so
     * one embedded work_struct per slot is sufficient and cannot fail to
     * be queued. */
    struct work_struct release_work;
    struct mm_struct *release_mm;   /* mm for the in-flight release_work */
    char comm[AC_MAX_COMM];
};

static struct ac_prot_entry ac_prots[AC_PROT_MAX];
static DEFINE_SPINLOCK(ac_prot_lock);
static unsigned int ac_prot_count;

static struct task_struct *ac_find_task(pid_t pid)
{
    struct pid *pidp = find_get_pid(pid);
    struct task_struct *task;

    if (!pidp)
        return NULL;
    task = get_pid_task(pidp, PIDTYPE_PID);
    put_pid(pidp);
    return task;
}

/* Resolve `nr` as a pid number within the pid namespace that host-pid
 * ref_pid lives in, rather than the caller's own namespace. Lets a
 * privileged caller target a process by its in-namespace pid (e.g. a
 * sandboxed/containerized game) when it can supply some other
 * host-resolvable pid known to be in that same namespace (ref_pid).
 *
 * find_pid_ns() has no internal locking (unlike find_get_pid(), which
 * wraps rcu_read_lock() itself), and task_active_pid_ns(ref_task) is
 * only safe to read while ref_task's reference is held -- ref_task could
 * otherwise exit concurrently on another CPU. So the namespace lookup and
 * find_pid_ns() call must both happen strictly before put_task_struct().
 * The resulting struct pid is pinned with get_pid() before the RCU
 * read-side critical section ends, mirroring how find_get_pid() itself
 * pins under rcu_read_lock(). */
static struct task_struct *ac_find_task_in_ns_of(pid_t nr, pid_t ref_pid)
{
    struct task_struct *ref_task, *target;
    struct pid_namespace *ns;
    struct pid *pidp;

    ref_task = ac_find_task(ref_pid);
    if (!ref_task)
        return NULL;

    rcu_read_lock();
    ns = task_active_pid_ns(ref_task);
    pidp = ns ? find_pid_ns(nr, ns) : NULL;
    if (pidp)
        get_pid(pidp);
    rcu_read_unlock();

    put_task_struct(ref_task);
    if (!pidp)
        return NULL;

    target = get_pid_task(pidp, PIDTYPE_PID);
    put_pid(pidp);
    return target;
}

/* mmu_notifier_register() takes an mm_count reference (mmgrab()) that only
 * mmu_notifier_unregister() balances (mmdrop(), unconditionally, even if
 * ->release() already ran) -- calling it is mandatory for every successful
 * register(), not just a courtesy. ac_del_prot_mm()/ac_clear_protected()
 * provide that call for the explicit-removal case, but nothing else ever
 * will for a slot whose mm exited organically: once ac_mmu_release() below
 * clears e->mm to NULL, no future scan can ever match this slot by mm
 * pointer again to unregister it. Deferred here via ac_wq -- this callback
 * must not call mmu_notifier_unregister() reentrantly on itself (see
 * ac_mmu_release()'s own comment), and its calling context isn't
 * guaranteed sleepable. The mm can't be freed before the worker runs: the
 * very mmgrab() reference this is balancing is what's keeping mm_count
 * elevated until then. The work_struct lives in the slot itself (see
 * ac_prot_entry.release_work), so queueing it needs no allocation and
 * therefore has no failure path. */
static void ac_prot_release_worker(struct work_struct *w)
{
    struct ac_prot_entry *e = container_of(w, struct ac_prot_entry,
                                            release_work);
    struct mm_struct *mm = e->release_mm;
    unsigned long flags;

    /* ->release() already ran synchronously before this worker was even
     * queued (that's how we got here), so this call's hlist_unhashed()
     * check will find it already unhashed and won't re-invoke release() --
     * it only performs the mdrop() this slot still owes. */
    mmu_notifier_unregister(&e->notifier, mm);

    spin_lock_irqsave(&ac_prot_lock, flags);
    e->release_mm = NULL;
    e->removing = false;
    spin_unlock_irqrestore(&ac_prot_lock, flags);
}

/* ->release() is invoked either by exit_mmap() when mm_users hits zero
 * (the normal "process actually exited" path) or synchronously from
 * within mmu_notifier_unregister() (explicit AC_IOCTL_DEL_PROC / module
 * unload / a successful exec-rekey's drop of the old entry) -- either way
 * this is the one and only place a table slot is cleared, so entry removal
 * can't race itself or be done twice. Must not call
 * mmu_notifier_unregister() synchronously from in here for the *organic*
 * case (that would reenter the generic release path we're already inside
 * of); see ac_prot_release_worker() for why and how that call still
 * happens, deferred.
 *
 * e->removing, already true here whenever ac_del_prot_mm()/
 * ac_clear_protected() is the one whose in-flight mmu_notifier_unregister()
 * call triggered this ->release() synchronously, is exactly the signal
 * needed to tell that apart from a real organic exit_mmap(): AC_EV_EXIT
 * must fire only for the latter -- the address space is still alive in
 * the former case (an operator's unprotect, module unload, or a
 * protected process re-exec'ing), so "protected process exited" would be
 * a false claim, and the caller's own in-flight unregister() call already
 * owes no further deferral (it does the mdrop() itself on return). */
static void ac_mmu_release(struct mmu_notifier *subscription,
                            struct mm_struct *mm)
{
    struct ac_prot_entry *e = container_of(subscription,
                                            struct ac_prot_entry, notifier);
    unsigned long flags;
    pid_t pid;
    char comm[AC_MAX_COMM];
    bool removed = false;
    bool caller_initiated = false;

    spin_lock_irqsave(&ac_prot_lock, flags);
    if (e->mm == mm) {
        pid = e->pid;
        strscpy(comm, e->comm, sizeof(comm));
        caller_initiated = e->removing;
        e->mm = NULL;
        if (!caller_initiated)
            e->removing = true;   /* pins the slot against ac_add_prot_mm()
                                    * reuse until the deferred worker's
                                    * unregister() call actually returns */
        WRITE_ONCE(ac_prot_count, ac_prot_count - 1);
        removed = true;
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    if (!removed)
        return;

    if (caller_initiated) {
        /* ac_del_prot_mm()/ac_clear_protected() is already inside its own
         * mmu_notifier_unregister() call for this exact slot; that call
         * does the mandatory mmdrop() itself on return, so no further
         * deferral is needed here. */
        return;
    }

    ac_emit(AC_EV_EXIT, pid, comm, "protected process exited");

    /* Allocation-free by construction: release_work is embedded in this
     * very slot and .removing (set above) guarantees no second release
     * for it can be in flight, so there is no failure path here that
     * could leak the slot's mm_count reference or pin the slot against
     * reuse -- which is exactly what the previous mempool_alloc() shape
     * did whenever the pool ran dry. queue_work() itself orders the
     * release_mm store below against the worker's read of it. */
    e->release_mm = mm;
    INIT_WORK(&e->release_work, ac_prot_release_worker);
    queue_work(ac_wq, &e->release_work);
}

static const struct mmu_notifier_ops ac_mmu_notifier_ops = {
    .release = ac_mmu_release,
};

/* Register `mm` (already pinned by the caller for the duration of this
 * call -- this function neither takes nor drops a reference on it) as
 * protected. Must be called from process context: mmu_notifier_register()
 * sleeps (mm->mmap_lock). Dedupes by mm pointer, same shape as the old
 * ac_add_prot_task() but keyed by address space instead of task.
 *
 * Two racing calls for the same mm (two AC_IOCTL_ADD_PROC calls naming
 * different threads of one process, or one racing ac_prot_add_worker()
 * after an exec rekey) must not both end up claiming a slot: see the
 * .claiming field's comment for why the dedupe scan checks AC_PROT_RESERVED
 * slots too, not just fully-registered ones. A slot mid-teardown
 * (.removing) is deliberately *not* treated as a dedupe match -- reporting
 * "already protected" for a registration that's about to actually vanish
 * (ac_del_prot_mm()/ac_clear_protected() completing moments later) would
 * be a false claim, so this proceeds to register a fresh one instead;
 * briefly having two independent registrations for the same mm during
 * that narrow handoff is harmless (the kernel allows it) and self-resolves
 * once the old one's teardown finishes. */
static int ac_add_prot_mm(struct mm_struct *mm, pid_t pid, const char *comm,
                           bool jit_allowed)
{
    unsigned long flags;
    int i, slot = -1;
    int ret;

    /* Kernel threads (PF_KTHREAD) never own an mm_struct (see issue #69's
     * concern about them wasting a registry slot) -- get_task_mm() already
     * returns NULL for one, so every caller here (ac_add_prot_pid(),
     * ac_clone_ret() via ac_schedule_prot_add()) bails out before ever
     * reaching this task. No separate PF_KTHREAD check is needed at the
     * mm layer. */
    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm && !ac_prots[i].removing) {
            ac_prots[i].jit_allowed = jit_allowed;  /* updatable via re-protect */
            spin_unlock_irqrestore(&ac_prot_lock, flags);
            return 0;                                /* already protected */
        }
        if (ac_prots[i].mm == AC_PROT_RESERVED && ac_prots[i].claiming == mm &&
            !ac_prots[i].cancel) {
            /* Another caller is already mid-register for this exact mm;
             * its registration will cover it once it lands, so don't also
             * claim a second slot for it. Unless it has been cancelled by
             * a racing ac_del_prot_mm() (.cancel): that claim is about to
             * be torn down again rather than published, so treating it as
             * a dedupe match would silently drop this registration, the
             * mirror image of the lost-delete .cancel exists to fix. */
            spin_unlock_irqrestore(&ac_prot_lock, flags);
            return 0;
        }
        if (!ac_prots[i].mm && !ac_prots[i].removing && slot < 0)
            slot = i;
    }
    if (slot < 0) {
        spin_unlock_irqrestore(&ac_prot_lock, flags);
        return -ENOSPC;
    }
    ac_prots[slot].mm = AC_PROT_RESERVED;
    ac_prots[slot].claiming = mm;
    ac_prots[slot].cancel = false;
    spin_unlock_irqrestore(&ac_prot_lock, flags);

    /* struct mmu_notifier has no ops parameter of its own -- the caller
     * sets ->ops directly before registering. */
    ac_prots[slot].notifier.ops = &ac_mmu_notifier_ops;
    ret = mmu_notifier_register(&ac_prots[slot].notifier, mm);

    spin_lock_irqsave(&ac_prot_lock, flags);
    /* .claiming/.cancel are defined only for the duration of the
     * AC_PROT_RESERVED window that ends here, so clear both on every exit
     * path rather than leaving whichever mm this was for visible in a
     * slot that no longer means it. */
    ac_prots[slot].claiming = NULL;
    if (ret) {
        ac_prots[slot].mm = NULL;
        ac_prots[slot].cancel = false;
        spin_unlock_irqrestore(&ac_prot_lock, flags);
        return ret;
    }
    if (ac_prots[slot].cancel) {
        /* An ac_del_prot_mm()/ac_clear_protected() call for this exact mm
         * arrived while register() was in flight and could not act on it
         * then (see .cancel). Honour it now, before the entry is ever
         * published: undo the registration instead of leaving the mm
         * protected despite an explicit removal. .removing pins the slot
         * across the unregister, exactly as ac_del_prot_mm() does for an
         * already-published entry; .mm is cleared first so the
         * ac_mmu_release() this triggers finds no match and neither emits
         * a spurious AC_EV_EXIT nor decrements ac_prot_count, which was
         * never incremented for this slot. The caller's own reference on
         * `mm` (held for the duration of this call by contract) is what
         * keeps it alive across the unregister. */
        ac_prots[slot].cancel = false;
        ac_prots[slot].mm = NULL;
        ac_prots[slot].removing = true;
        spin_unlock_irqrestore(&ac_prot_lock, flags);

        mmu_notifier_unregister(&ac_prots[slot].notifier, mm);

        spin_lock_irqsave(&ac_prot_lock, flags);
        ac_prots[slot].removing = false;
        spin_unlock_irqrestore(&ac_prot_lock, flags);
        return 0;
    }
    ac_prots[slot].mm = mm;
    ac_prots[slot].pid = pid;
    ac_prots[slot].jit_allowed = jit_allowed;
    strscpy(ac_prots[slot].comm, comm, sizeof(ac_prots[slot].comm));
    WRITE_ONCE(ac_prot_count, ac_prot_count + 1);
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return 0;
}

/* Linux fs/proc/array.c proc_pid_stat() field 22:
 * nsec_to_clock_t(timens_add_boottime_ns(task->start_boottime)).
 * This project requires NSEC_PER_SEC % USER_HZ == 0 (checked above),
 * so nsec_to_clock_t's first branch reduces to div_u64(x,
 * NSEC_PER_SEC / USER_HZ). The caller is assumed to read /proc in
 * the init time namespace. */
static u64 ac_task_starttime(const struct task_struct *t)
{
    return div_u64(t->start_boottime, NSEC_PER_SEC / USER_HZ);
}

/* Is the pinned task `t` the process that the caller meant? Its pid alone
 * doesn't say: that process may have exited since the caller looked at it,
 * and the pid may have gone to another one (#36). */
static bool ac_task_is_expected(const struct task_struct *t,
                                const struct ac_proc_id *id)
{
    return !id->starttime || ac_task_starttime(t) == id->starttime;
}

static int ac_add_prot_pid(struct ac_proc_id *id)
{
    pid_t pid = id->pid, ref_pid = id->ref_pid;
    struct task_struct *t = ref_pid > 0 ? ac_find_task_in_ns_of(pid, ref_pid)
                                         : ac_find_task(pid);
    struct mm_struct *mm;
    /* Snapshot via the canonical accessor (#19): a direct t->comm read can
     * tear against a concurrent PR_SET_NAME/exec rename. get_task_comm()
     * needs an array destination (BUILD_BUG_ON on pointers), so snapshot
     * locally, then pad-copy into the caller's struct. */
    char comm[AC_MAX_COMM];
    int ret;

    if (!t)
        return -ESRCH;
    if (!ac_task_is_expected(t, id)) {
        put_task_struct(t);
        return -ESTALE;
    }
    get_task_comm(comm, t);
    strscpy_pad(id->comm, comm, AC_MAX_COMM);
    mm = get_task_mm(t);
    if (!mm) {
        put_task_struct(t);
        return -ESRCH;  /* kernel thread, or already tearing down */
    }
    ret = ac_add_prot_mm(mm, t->pid, comm, id->jit_allowed != 0);
    put_task_struct(t);
    mmput(mm);           /* process context (ioctl): plain mmput() is fine */
    return ret;
}

/* Unregister `mm` (caller-pinned, same convention as ac_add_prot_mm()).
 * Process context only: mmu_notifier_unregister() sleeps, and it invokes
 * ac_mmu_release() synchronously before returning, which does the actual
 * table cleanup -- so there's no separate removal step here. No-op if
 * `mm` has no registry entry (including if ac_mmu_release() already ran
 * for it concurrently, e.g. the process exited right as this was
 * called).
 *
 * The match-and-mark below has to happen in the same ac_prot_lock critical
 * section: finding slot i under the lock, dropping the lock, and only then
 * marking it as being removed would leave a window where ac_add_prot_mm()
 * can see the slot as free (once ac_mmu_release() clears it from a
 * concurrent exit_mmap()) and reinitialise ac_prots[i].notifier for an
 * unrelated mm before the mmu_notifier_unregister() call below runs --
 * which would then unregister a notifier that no longer belongs to `mm`
 * at all, corrupting whatever mm it now belongs to. Marking .removing
 * under the same lock that finds the match closes that window: it stops
 * ac_add_prot_mm() from reusing the slot (see its free-slot scan) for as
 * long as this call is in flight, regardless of whether ac_mmu_release()
 * also fires concurrently and clears .mm out from under it.
 *
 * "No registry entry" is genuinely not the same as "no match", though: a
 * slot that is mid-registration for this exact mm (.mm ==
 * AC_PROT_RESERVED, .claiming == mm) holds no notifier registration yet,
 * so there is nothing this call can unregister -- but ac_add_prot_mm() is
 * about to publish it as a live entry moments from now. Returning here as
 * if nothing matched loses the removal outright: AC_IOCTL_DEL_PROC reports
 * success while the process stays protected, and nothing ever retries. So
 * flag the claim instead (.cancel) and let ac_add_prot_mm() undo it at the
 * one point where undoing it is actually possible -- right after its
 * register() call returns. Every matching claim is flagged, not just the
 * first: ac_add_prot_mm()'s .removing dedupe exception can transiently
 * leave more than one claim in flight for a single mm. */
static void ac_del_prot_mm(struct mm_struct *mm)
{
    unsigned long flags;
    int i;
    bool found = false;

    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm && !ac_prots[i].removing) {
            ac_prots[i].removing = true;
            found = true;
            break;
        }
    }
    if (!found) {
        int j;

        for (j = 0; j < AC_PROT_MAX; j++) {
            if (ac_prots[j].mm == AC_PROT_RESERVED &&
                ac_prots[j].claiming == mm)
                ac_prots[j].cancel = true;
        }
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    if (!found)
        return;

    mmu_notifier_unregister(&ac_prots[i].notifier, mm);

    spin_lock_irqsave(&ac_prot_lock, flags);
    ac_prots[i].removing = false;
    spin_unlock_irqrestore(&ac_prot_lock, flags);
}

/* Fork inheritance already extends *protection* itself to children (see
 * ac_clone_ret()); mirror that for jit_allowed too, so a legitimate
 * JIT-marked process's child processes don't generate false anon-exec
 * reports just because the flag reset to false on them.
 *
 * Dedup in ac_add_prot_mm() is by mm pointer, so there's exactly one entry
 * per address space in the steady state, and a concurrent ADD_PROC racing
 * an in-flight register for the same mm no longer creates a second one
 * either (see the .claiming field's comment). The one remaining source of
 * a transient duplicate is narrower: ac_add_prot_mm() deliberately doesn't
 * treat a slot mid-teardown (.removing) as a dedupe match, so a fresh
 * AC_IOCTL_ADD_PROC racing an in-flight ac_del_prot_mm()/
 * ac_clear_protected() for the same mm can briefly leave two entries for
 * it until the old one's teardown finishes (see ac_add_prot_mm()'s own
 * comment). AND-reduce across every matching entry, same as the old
 * task-keyed ac_task_jit_allowed(): the mm is jit_allowed only if *every*
 * entry for it agrees, failing toward the safer (more likely to report)
 * state rather than depending on scan order or which entry wins the
 * race. */
static bool ac_prot_jit_allowed_mm(struct mm_struct *mm)
{
    unsigned long flags;
    int i;
    bool jit_allowed = true;
    bool found = false;

    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm) {
            found = true;
            jit_allowed = jit_allowed && ac_prots[i].jit_allowed;
        }
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return found && jit_allowed;
}

static bool ac_is_protected_mm(struct mm_struct *mm)
{
    unsigned long flags;
    int i;
    bool prot = false;

    if (!mm)
        return false;
    /* #95: this is on every fork/thread-creation path (via ac_clone_ret())
     * as well as ptrace/process_vm, and the overwhelmingly common case is
     * that nothing at all is protected.  Skip the global irq-disabling
     * lock and the AC_PROT_MAX-entry scan in that case.  ac_prot_count is
     * changed only under ac_prot_lock, and a slot's mm is cleared before
     * the count is decremented, so a stale zero can only describe an mm
     * that was not protected when it was read -- a slot still being
     * registered is not yet visible to any of these checks either. */
    if (!READ_ONCE(ac_prot_count))
        return false;
    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX; i++) {
        if (ac_prots[i].mm == mm) {
            prot = true;
            break;
        }
    }
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return prot;
}

/* current's own mm -- reading current->mm directly (no get_task_mm()) is
 * safe since a task can't have its own ->mm concurrently freed out from
 * under itself. */
static bool ac_is_protected_current(void)
{
    return ac_is_protected_mm(current->mm);
}

/* Like ac_is_protected_mm(), but for an arbitrary target task_struct
 * rather than current -- process_vm_readv(2)/writev(2) and ptrace(2)
 * accept any thread ID in a process, not just its tgid, and every thread
 * shares the same mm_struct, so a target-permission check must resolve
 * the target's mm rather than compare task/thread-group identity. Safe
 * from kprobe context: get_task_mm() only takes task_lock() (a spinlock)
 * and bumps mm_users, it doesn't sleep -- but the matching drop uses
 * mmput_async() rather than plain mmput(), since *that* call can run the
 * real teardown (sleeps) if it happens to be the last reference, which a
 * kprobe pre-handler must never risk. */
static bool ac_is_protected_task_mm(struct task_struct *t)
{
    struct mm_struct *mm = get_task_mm(t);
    bool prot;

    if (!mm)
        return false;
    prot = ac_is_protected_mm(mm);
    mmput_async(mm);
    return prot;
}

/* ------------------------------------------------------------------ */
/* deferred mm (un)registration -- see the block comment at the top of  */
/* the registry section above for why kprobe/kretprobe-originated        */
/* add/rekey requests can't call mmu_notifier_register()/_unregister()   */
/* directly and must hand off to ac_wq instead.                         */
/*                                                                      */
/* Fork-then-exec race (#6): a protected process's child forks, and     */
/* ac_clone_ret() queues a fork-inherit request for the child's mm onto */
/* ac_wq -- but if the child execs before ac_prot_add_worker() dequeues */
/* and runs that request, ac_exec_entry() (running in the exec's own    */
/* entry_handler, before exec_mmap() replaces current->mm) finds        */
/* current->mm not yet in ac_prots[] (registration is still queued, not */
/* done) and would otherwise treat the child as unprotected: no rekey,  */
/* nothing. The worker then goes on to register the child's now-stale   */
/* pre-exec mm -- which nothing uses any more -- while the actual       */
/* post-exec image the child is now running under is never registered   */
/* at all, a real gap in ptrace/process_vm coverage for exactly the     */
/* window inheritance is supposed to close.                             */
/*                                                                      */
/* ac_pending_forks below is what closes it: a fork-inherit request     */
/* links itself into this list at queue time (see                       */
/* ac_schedule_prot_add_req()), and ac_exec_entry() -- finding           */
/* current->mm not in ac_prots[] -- scans it too. A match (same mm AND  */
/* current's tgid is the forked pid) means "there's a fork-inherit for   */
/* exactly this process still in flight"; it claims the request and     */
/* records the request pointer plus its generation tag (req_id, against */
/* struct recycling) in its own kretprobe instance data, where          */
/* ac_exec_ret() can find it again. A chained second exec before the   */
/* worker consumed the first handoff matches the same way via post_mm   */
/* (see below).                                                         */
/*                                                                      */
/* The worker owns the post-exec handoff, not the kretprobe: once        */
/* claimed, ac_prot_add_worker() waits -- bounded by                      */
/* AC_EXEC_HANDOFF_TIMEOUT_MS -- for ac_exec_ret() to post the mm        */
/* current actually ended up with into the request itself (post_mm,      */
/* reference included), then registers that instead of the stale         */
/* pre-exec mm. Posting into an already-existing struct needs no         */
/* allocation at all, so a mempool_alloc() failure can no longer strand  */
/* current->mm unprotected after the worker stood down on the pre-exec   */
/* mm: the previous shape queued a *second* request from atomic          */
/* (kretprobe) context for the post-exec image and silently dropped it   */
/* when the pool was dry. The only allocation left anywhere near this    */
/* path is the fallback when the worker already resolved the request     */
/* (timeout, see below) before ac_exec_ret() ran and a fresh request     */
/* must be queued after all -- that failure is reported via AC_EV_INFO,  */
/* never silently dropped.                                               */
/*                                                                      */
/* ac_prot_add_worker() checks the claim right before registering a      */
/* fork-inherit mm -- but, critically, does not unlink its own request   */
/* from this list until that registration attempt (skipped or not) is    */
/* fully resolved: unlinking any earlier would open a window where a     */
/* racing ac_exec_entry() finds neither this list (already unlinked) nor */
/* ac_prots[] (registration not actually finished yet) and wrongly       */
/* concludes there's nothing to claim. A claim landing while             */
/* ac_add_prot_mm() itself is sleeping (it can, on mmap_lock) is         */
/* likewise harmless: the worker re-checks post_mm under the same lock   */
/* right after registering and registers the handoff too, so at worst    */
/* both get registered (the stale one self-releases once the exec'd      */
/* task drops it), never neither -- and the handoff reference is always  */
/* consumed exactly once, so nothing leaks.                              */
/*                                                                      */
/* Deliberately not a fixed-size table: the request struct this list     */
/* threads through (struct ac_prot_add_req) is itself mempool-backed, so */
/* every fork-inherit request that can be queued at all already has      */
/* somewhere to record its pending-claim state -- no separate capacity   */
/* to run out of, and so no silent "table full" mode that would          */
/* reintroduce this same race for whichever fork didn't get a slot.      */
/*                                                                      */
/* This closes the queued-but-not-started window, which is the one an   */
/* attacker can actually make wide (workqueue dispatch latency, no      */
/* upper bound). It does not close the much narrower windows already    */
/* inherent to ac_add_prot_mm() itself -- between claiming a slot as     */
/* AC_PROT_RESERVED and mmu_notifier_register() actually returning,      */
/* ac_is_protected_mm() still reads that mm as unprotected, since        */
/* AC_PROT_RESERVED carries no mm identity by design (see its own        */
/* comment) -- nor the same sliver in the worker's own handoff           */
/* registration after it consumed post_mm and unlinked: an exec landing  */
/* in either single-syscall-duration sliver still isn't redirected.      */
/* Left as is: closing either would mean every ac_is_protected_mm()      */
/* caller also has to understand claiming, for windows that -- unlike    */
/* the one above -- aren't attacker-controllable to any useful degree.   */
/* ------------------------------------------------------------------ */
static LIST_HEAD(ac_pending_forks);
static DEFINE_SPINLOCK(ac_pending_fork_lock);
static atomic_t ac_prot_req_seq = ATOMIC_INIT(0);
/* Bound for ac_prot_add_worker() waiting on a claimed fork-inherit's exec */
/* handoff (see ac_pending_forks' comment). An execve body is normally     */
/* microseconds to milliseconds; this is orders of margin, and it bounds   */
/* the workqueue stall -- and the module-unload flush -- when the ret      */
/* probe never runs to post the handoff (kretprobe maxactive overflow, or  */
/* the task dying mid-exec). On timeout the worker falls back to           */
/* registering the stale pre-exec mm and says so loudly.                   */
#define AC_EXEC_HANDOFF_TIMEOUT_MS 5000

struct ac_prot_add_req {
    struct work_struct work;
    struct list_head pending_link; /* linked into ac_pending_forks iff
                                     * old_mm == NULL, from queue time
                                     * until ac_prot_add_worker()'s own
                                     * registration attempt for mm is
                                     * resolved -- see ac_pending_forks'
                                     * comment above */
    struct mm_struct *mm;        /* new mm to register; ref owned by this
                                   * request until the worker mmput()s it */
    struct mm_struct *old_mm;    /* exec-rekey only: entry to drop once mm
                                   * is registered; NULL for a plain fork-
                                   * inherit add */
    pid_t new_pid;
    char new_comm[AC_MAX_COMM];
    pid_t src_pid;                /* parent (fork) or pre-exec self (exec) */
    char src_comm[AC_MAX_COMM];
    bool jit_allowed;
    /* Meaningful only while old_mm == NULL and still linked into
     * ac_pending_forks. claimed is set by ac_exec_entry() when it finds
     * and claims this request: tells ac_prot_add_worker() to wait for
     * the exec path's handoff (post_mm et al.) and register that instead
     * of the now-stale pre-exec mm -- see ac_pending_forks' comment. */
    bool claimed;
    struct completion handoff_done; /* signaled by ac_exec_ret() once it has
                                     * posted post_mm (or found nothing to
                                     * post); waited on by the worker iff
                                     * claimed. Init at queue time so a
                                     * complete() racing ahead of the wait
                                     * can't be lost. */
    struct mm_struct *post_mm;      /* exec handoff: the mm current ended up
                                     * with, reference included. Set under
                                     * ac_pending_fork_lock, consumed exactly
                                     * once by the worker. */
    pid_t post_pid;
    char post_comm[AC_MAX_COMM];
    int req_id;                     /* generation tag from ac_prot_req_seq:
                                     * ac_exec_ret() validates pointer *and*
                                     * id under the lock, so a recycled
                                     * request struct at the same address
                                     * can't be mistaken for the claimed one. */
};

static void ac_prot_add_worker(struct work_struct *w)
{
    struct ac_prot_add_req *r = container_of(w, struct ac_prot_add_req, work);
    int ret;
    unsigned long flags;

    if (!r->old_mm) {
        /* Fork-inherit request: check whether an exec already raced
         * ahead of us and claimed this mm (see ac_pending_forks'
         * comment above). If so, the exec path posts the mm current
         * actually ended up with into this request -- wait for that
         * handoff (bounded) and register it instead of the stale
         * pre-exec mm. The handoff itself needs no allocation, so unlike
         * the old shape (queue a second request from atomic context)
         * there is no failure mode that strands the new image
         * unprotected here. */
        bool claimed;

        spin_lock_irqsave(&ac_pending_fork_lock, flags);
        claimed = r->claimed;
        spin_unlock_irqrestore(&ac_pending_fork_lock, flags);

        if (claimed) {
            struct mm_struct *post;

            wait_for_completion_timeout(&r->handoff_done,
                    msecs_to_jiffies(AC_EXEC_HANDOFF_TIMEOUT_MS));

            spin_lock_irqsave(&ac_pending_fork_lock, flags);
            post = r->post_mm;
            r->post_mm = NULL;
            if (post) {
                r->new_pid = r->post_pid;
                strscpy(r->new_comm, r->post_comm, sizeof(r->new_comm));
            }
            list_del(&r->pending_link);
            spin_unlock_irqrestore(&ac_pending_fork_lock, flags);

            if (post) {
                mmput(r->mm);   /* stale pre-exec image: nothing runs it */
                r->mm = post;   /* adopt the handoff reference */
                ret = ac_add_prot_mm(r->mm, r->new_pid, r->new_comm,
                                     r->jit_allowed);
                if (ret == 0)
                    ac_emit(AC_EV_FORK, r->new_pid, r->new_comm,
                            "child of protected pid %d (%s) exec'd before "
                            "fork-inherit landed; protection transferred to "
                            "the new image",
                            r->src_pid, r->src_comm);
                else
                    ac_emit(AC_EV_INFO, r->new_pid, r->new_comm,
                            "child of protected pid %d (%s) exec'd before "
                            "fork-inherit landed but new image NOT "
                            "protected: %d",
                            r->src_pid, r->src_comm, ret);
            } else {
                /* The ret probe never posted -- missed (kretprobe
                 * maxactive overflow) or the task died mid-exec. Fall
                 * back to the stale pre-exec mm rather than silently
                 * dropping the inherit, and say so loudly: if the exec
                 * did succeed, its image may be unprotected. */
                ret = ac_add_prot_mm(r->mm, r->new_pid, r->new_comm,
                                     r->jit_allowed);
                ac_emit(AC_EV_INFO, r->new_pid, r->new_comm,
                        "child of protected pid %d (%s) exec handoff lost; "
                        "registered pre-exec image instead (post-exec image "
                        "may be unprotected): %d",
                        r->src_pid, r->src_comm, ret);
            }
            mmput(r->mm);
            mempool_free(r, ac_prot_add_pool);
            return;
        }
    }

    ret = ac_add_prot_mm(r->mm, r->new_pid, r->new_comm, r->jit_allowed);

    if (!r->old_mm) {
        /* Unlink only now that our own registration attempt above is
         * fully resolved (see ac_pending_forks' comment) -- regardless of
         * whether ac_exec_entry() claimed this request while
         * ac_add_prot_mm() was running (possible: it can sleep on
         * mmap_lock inside mmu_notifier_register()). That race stays
         * harmless: the exec path posts its handoff into this same
         * request, which is picked up and registered below too, so at
         * worst both this mm and the exec's own current get registered
         * (the stale one self-releases once the exec'd task drops it),
         * never neither. Consuming post_mm here (rather than leaving it)
         * is also what keeps the handoff reference balanced: without
         * this, a post landing between the claim check above and the
         * unlink here would leak its reference and leave the new image
         * unprotected. */
        struct mm_struct *post;
        pid_t post_pid;
        char post_comm[AC_MAX_COMM];

        spin_lock_irqsave(&ac_pending_fork_lock, flags);
        post = r->post_mm;
        r->post_mm = NULL;
        if (post) {
            post_pid = r->post_pid;
            strscpy(post_comm, r->post_comm, sizeof(post_comm));
        }
        list_del(&r->pending_link);
        spin_unlock_irqrestore(&ac_pending_fork_lock, flags);

        if (post) {
            if (post == r->mm) {
                /* Failed exec: the handoff is the same mm as just
                 * registered above (already covered) -- just drop the
                 * extra reference. */
                mmput(post);
            } else {
                int ret2 = ac_add_prot_mm(post, post_pid, post_comm,
                                          r->jit_allowed);

                if (ret2 == 0)
                    ac_emit(AC_EV_FORK, post_pid, post_comm,
                            "child of protected pid %d (%s) exec'd during "
                            "fork-inherit registration; protection carried "
                            "to the new image",
                            r->src_pid, r->src_comm);
                else
                    ac_emit(AC_EV_INFO, post_pid, post_comm,
                            "child of protected pid %d (%s) exec'd during "
                            "fork-inherit registration but new image NOT "
                            "protected: %d",
                            r->src_pid, r->src_comm, ret2);
                mmput(post);
            }
        }
    }

    if (r->old_mm) {
        /* Our own exec-entry pin is one mm_users reference; any other
         * means a task that shared old_mm (vfork(), clone(CLONE_VM),
         * clone(CLONE_VM | CLONE_PARENT), ...) is still running in it,
         * so its entry must stay (#83). Should that last sharer exit
         * right after this read, the old entry just self-releases via
         * ac_mmu_release() on the mmput() below. */
        bool still_shared = atomic_read(&r->old_mm->mm_users) > 1;

        if (ret == 0 && still_shared) {
            ac_emit(AC_EV_FORK, r->new_pid, r->new_comm,
                    "pid %d exec'd out of a protected address space still "
                    "in use; new image protected, existing entry kept",
                    r->src_pid);
        } else if (ret == 0) {
            ac_del_prot_mm(r->old_mm);
            ac_emit(AC_EV_EXEC, r->new_pid, r->new_comm,
                    "protected pid %d re-exec'd; protection carried to new image",
                    r->src_pid);
        } else {
            ac_emit(AC_EV_INFO, r->src_pid, r->src_comm,
                    "protected pid %d re-exec'd but NOT re-registered: %d",
                    r->src_pid, ret);
        }
        mmput(r->old_mm);
    } else {
        if (ret == 0)
            ac_emit(AC_EV_FORK, r->new_pid, r->new_comm,
                    "child of protected pid %d (%s); protection inherited",
                    r->src_pid, r->src_comm);
        else
            ac_emit(AC_EV_INFO, r->new_pid, r->new_comm,
                    "child of protected pid %d (%s) NOT protected: %d",
                    r->src_pid, r->src_comm, ret);
    }
    mmput(r->mm);
    mempool_free(r, ac_prot_add_pool);
}

static bool ac_schedule_prot_add_req(struct mm_struct *mm,
                                      struct mm_struct *old_mm,
                                      pid_t new_pid, const char *new_comm,
                                      pid_t src_pid, const char *src_comm,
                                      bool jit_allowed)
{
    /* mempool_alloc() with GFP_ATOMIC falls back to ac_prot_add_pool's
     * pre-reserved elements instead of returning NULL whenever a plain
     * kmalloc(GFP_ATOMIC) would have -- see the pool's own comment for why
     * silently dropping this request (leaving a should-be-protected mm
     * unregistered) isn't acceptable here. The NULL check below is
     * defense in depth, not the expected path: it can in principle still
     * fail if more than AC_PROT_MAX requests are simultaneously
     * outstanding *and* the underlying allocator is also failing. */
    struct ac_prot_add_req *r = mempool_alloc(ac_prot_add_pool, GFP_ATOMIC);

    if (!r) {
        mmput_async(mm);
        if (old_mm)
            mmput_async(old_mm);
        return false;
    }
    INIT_WORK(&r->work, ac_prot_add_worker);
    r->mm = mm;
    r->old_mm = old_mm;
    r->new_pid = new_pid;
    strscpy(r->new_comm, new_comm, sizeof(r->new_comm));
    r->src_pid = src_pid;
    strscpy(r->src_comm, src_comm, sizeof(r->src_comm));
    r->jit_allowed = jit_allowed;
    r->claimed = false;
    r->post_mm = NULL;
    r->req_id = 0;
    init_completion(&r->handoff_done);

    if (!old_mm) {
        /* Fork-inherit request: link into ac_pending_forks so a racing
         * ac_exec_entry() for exactly this mm can find and claim it (see
         * that list's comment above ac_prot_add_worker()). Linking here,
         * before queue_work() below, and unlinking only once
         * ac_prot_add_worker() has fully resolved its own registration
         * attempt is what keeps this request visible for exactly as long
         * as there's a window where neither ac_prots[] nor this list
         * would otherwise reflect it. No capacity check needed: this
         * request struct is itself mempool-backed, so linking it costs
         * nothing beyond what allocating it already did. */
        unsigned long flags;

        spin_lock_irqsave(&ac_pending_fork_lock, flags);
        r->req_id = atomic_inc_return(&ac_prot_req_seq);
        list_add(&r->pending_link, &ac_pending_forks);
        spin_unlock_irqrestore(&ac_pending_fork_lock, flags);
    }

    queue_work(ac_wq, &r->work);
    return true;
}

/* Queue `mm` (caller's get_task_mm() reference -- handed off, always
 * consumed via mmput()/mmput_async() by the worker or on failure here) for
 * protection inherited from a fork. Callable from kretprobe context
 * (ac_clone_ret()), and from ac_exec_ret()'s fallback paths. Returns false
 * on allocation failure (refs already dropped); callers must report it --
 * see ac_schedule_prot_add_req(). The fork-race handoff itself needs no
 * allocation (see ac_pending_forks' comment), so its success path never
 * touches this failure mode. */
static bool ac_schedule_prot_add(struct mm_struct *mm, pid_t new_pid,
                                  const char *new_comm, pid_t parent_pid,
                                  const char *parent_comm, bool jit_allowed)
{
    return ac_schedule_prot_add_req(mm, NULL, new_pid, new_comm, parent_pid,
                              parent_comm, jit_allowed);
}

/* Queue a rekey from `old_mm` to `new_mm` after a protected task's
 * execve() replaced its address space. Both are caller-pinned references,
 * handed off the same way. Callable from kretprobe context (the exec
 * kretprobes below). Same false-on-failure contract as above: on false
 * the old entry is retained (never removed), so the caller must report
 * the unprotected new image loudly. */
static bool ac_schedule_prot_rekey(struct mm_struct *old_mm,
                                    struct mm_struct *new_mm, pid_t pid,
                                    const char *comm, bool jit_allowed)
{
    return ac_schedule_prot_add_req(new_mm, old_mm, pid, comm, pid, comm,
                              jit_allowed);
}

/* lock state: pinned by AC_IOCTL_LOCK (try_module_get) */
static atomic_t ac_lock_count = ATOMIC_INIT(0);

/* Ceiling on the LOCK nesting depth.  The intended use is one LOCK held by
 * the daemon, so anything past a handful is a caller bug or a deliberate
 * attempt to grow the module refcount without bound (each LOCK takes a
 * try_module_get() that only a matching UNLOCK releases).  Refusing past
 * the ceiling keeps a misbehaving privileged caller from making the module
 * permanently unloadable -- the count and the reference stay in balance,
 * so the existing UNLOCKs still unwind it. */
#define AC_LOCK_MAX 16

static unsigned int ac_protected_count(void)
{
    unsigned long flags;
    unsigned int n;

    spin_lock_irqsave(&ac_prot_lock, flags);
    n = ac_prot_count;
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return n;
}

static int ac_list_protected(struct ac_prot_list *out)
{
    unsigned long flags;
    unsigned int n = 0;
    int i;

    spin_lock_irqsave(&ac_prot_lock, flags);
    for (i = 0; i < AC_PROT_MAX && n < AC_MAX_PROTS; i++) {
        if (!ac_prots[i].mm || ac_prots[i].mm == AC_PROT_RESERVED)
            continue;
        out->items[n].pid = ac_prots[i].pid;
        out->items[n].jit_allowed = ac_prots[i].jit_allowed;
        strscpy(out->items[n].comm, ac_prots[i].comm,
                sizeof(out->items[n].comm));
        n++;
    }
    out->count = n;
    spin_unlock_irqrestore(&ac_prot_lock, flags);
    return 0;
}

/* ------------------------------------------------------------------ */
/* kill-from-workqueue (safe delivery from atomic kprobe context)      */
/* ------------------------------------------------------------------ */
struct ac_kill_req {
    struct work_struct work;
    struct pid *pid;
};

static void ac_kill_worker(struct work_struct *w)
{
    struct ac_kill_req *r = container_of(w, struct ac_kill_req, work);
    struct task_struct *t = get_pid_task(r->pid, PIDTYPE_PID);

    if (t) {
        pr_info("policy: SIGKILL pid %d (attacked a protected process)\n",
                t->pid);
        send_sig(SIGKILL, t, 0);
        put_task_struct(t);
    }
    put_pid(r->pid);
    mempool_free(r, ac_kill_pool);
}

static void ac_schedule_kill(struct task_struct *victim)
{
    struct ac_kill_req *r;

    if (!victim)
        return;
    r = mempool_alloc(ac_kill_pool, GFP_ATOMIC);
    if (!r) {
        atomic_inc(&ac_kill_dropped);
        pr_warn("anticheat: kill work dropped (pool exhausted)\n");
        return;
    }
    INIT_WORK(&r->work, ac_kill_worker);
    r->pid = get_task_pid(victim, PIDTYPE_PID);
    queue_work(ac_wq, &r->work);
}
/* ------------------------------------------------------------------ */
/* kprobes                                                             */
/* ------------------------------------------------------------------ */
static struct kprobe ac_kp_ptrace32;


static int ac_ptrace_pre(struct kprobe *p, struct pt_regs *regs)
{
    /*
     * Modern x86-64 syscall wrappers (__x64_sys_*, __ia32_sys_*) are
     * `long f(const struct pt_regs *regs)`: %rdi at entry points to the
     * syscall's pt_regs frame, and the wrapper unpacks the arguments
     * from it.  regs->di is the frame pointer, not the request.
     *
     * The native (__x64_sys_ptrace) wrapper unpacks its first two
     * arguments from args->di/args->si (the x86-64 argument registers).
     * The compat (__ia32_compat_sys_ptrace) wrapper instead unpacks them
     * from args->bx/args->cx, since ia32 syscall entry passes arguments in
     * ebx, ecx, edx, esi, edi, ebp rather than the native ABI's rdi,
     * rsi, rdx, r10, r8, r9. Reading di/si for the compat probe would
     * pick up the wrong register (ia32 arg5/arg4), silently mismatching
     * every compat ptrace() call.
     */
    struct pt_regs *args = (struct pt_regs *)regs->di;
    bool is_compat = (p == &ac_kp_ptrace32);
    long request, target;
    char tcomm[AC_MAX_COMM] = "?";
    char ccomm[AC_MAX_COMM];
    bool deny = false, kill = false, killed = false;
    unsigned int suppressed;
    int rc;

    /* `args` is trusted only as far as regs->di actually points at a real
     * pt_regs frame -- if this probe ever lands on a different call site,
     * or a future kernel changes the wrapper ABI, it's an arbitrary
     * pointer. A raw args->field dereference here runs in atomic kprobe
     * context, where a bad address is an unrecoverable oops, not a
     * fault we can handle -- so every read/write through it goes through
     * the same *_nofault() machinery ac_kread() already uses for the
     * syscall-table scan. */
    if (is_compat) {
        if (ac_kread(&request, &args->bx, sizeof(request)) ||
            ac_kread(&target, &args->cx, sizeof(target)))
            return 0;
    } else {
        if (ac_kread(&request, &args->di, sizeof(request)) ||
            ac_kread(&target, &args->si, sizeof(target)))
            return 0;
    }

    if (request == PTRACE_TRACEME) {
        /* the protected process itself asks to be traced; PTRACE_TRACEME
         * ignores its arguments, so args->si holds whatever was in the
         * register — report current->pid, not stale garbage */
        if (ac_is_protected_current()) {
            get_task_comm(tcomm, current);
            target = current->pid;
            deny = true;
        }
    } else if (target > 0) {
        /* Resolved task, not a pid compare -- same reasoning as
         * ac_process_vm_pre() below. A request aimed at the caller's own
         * thread group is left to the kernel, which already refuses it
         * (ptrace_attach() returns -EPERM for same_thread_group(), and no
         * other request gets past ptrace_check_attach() without a prior
         * attach): denying it here as well would only add a SIGKILL of
         * the protected game itself under the default ac_policy (#28).
         * There is deliberately no exemption for a caller that is itself
         * protected: protection is inherited across fork, so one would
         * let any compromised child of the game attach to it. The cost is
         * that out-of-process crash handlers are denied too (#151).
         * put_task_struct() is fine in this atomic context: the
         * task_struct free path is RCU-delayed. */
        struct task_struct *t = ac_find_task((pid_t)target);

        if (t) {
            if (!same_thread_group(t, current) &&
                ac_is_protected_task_mm(t)) {
                get_task_comm(tcomm, t);
                deny = true;
                kill = true;
            }
            put_task_struct(t);
        }
    }
    if (!deny)
        return 0;

    /* Snapshot the caller's own comm once for the log lines below (#19) --
     * passing current->comm straight into the format args would read it
     * twice, potentially tearing against a concurrent rename between the
     * two reads. */
    get_task_comm(ccomm, current);
    if (ac_deny_event_allowed(&ac_deny_rl_ptrace, &suppressed)) {
        if (suppressed)
            ac_emit(AC_EV_PTRACE, (int)target, tcomm,
                    "%u further ptrace denial(s) not logged (rate limit)",
                    suppressed);
        ac_emit(AC_EV_PTRACE, (int)target, tcomm,
                "ptrace req %ld by pid %d (%s) DENIED",
                request, current->pid, ccomm);
    }

    killed = kill && (READ_ONCE(ac_policy) & 0x1);
    if (killed)
        ac_schedule_kill(current);

    /* Neutralise the syscall: rewrite the request slot in the frame to an
     * invalid value.  ptrace() rejects unknown requests with -EIO and
     * performs no side effects, so the tracer sees a clean failure. The
     * reads above having succeeded means `args` does point at readable
     * memory, but a nofault write is still the right tool here: it's the
     * same "don't oops in atomic context on a bad address" guarantee,
     * and costs nothing on the expected path. */
    if (is_compat)
        rc = ac_kwrite_long(&args->bx, (unsigned long)-1);
    else
        rc = ac_kwrite_long(&args->di, (unsigned long)-1);

    if (rc) {
        /* Should be unreachable: args->{bx,di} is the very address
         * ac_kread() just read successfully above, on the same
         * always-mapped-RW kernel stack page, with nothing in between
         * that could change that. If it somehow fails anyway, we can no
         * longer neutralise this call -- ptrace() may still run with its
         * original, un-denied arguments. Escalate unconditionally: kill
         * the caller regardless of ac_policy (that bit governs the
         * normal deny path above, not this emergency fallback), since
         * the primary defense has already failed and letting the caller
         * keep running would defeat the deny entirely. A queued SIGKILL
         * alone is not containment -- the worker runs after this handler
         * returns, i.e. after the syscall has already run, and pool
         * exhaustion can drop the kill outright -- so also skip the
         * probed wrapper synchronously, returning the same -EIO the
         * neutralisation would have produced. Either barrier stops the
         * attack on its own. */
        pr_crit("anticheat: ptrace neutralisation write failed for req %ld target %d (%s) by pid %d (%s) -- killing caller\n",
                request, (int)target, tcomm, current->pid, ccomm);
        if (!killed)
            ac_schedule_kill(current);
        ac_skip_syscall(regs, -EIO);
        return 1;
    }
    return 0;
}

/* process_vm_readv(2)/process_vm_writev(2): the standard way to read or
 * write another process's memory without ever calling ptrace(2), so the
 * ptrace kprobe above doesn't see it at all. Both syscalls take the target
 * pid as their first argument (SYSCALL_DEFINE6(process_vm_read{v,writev},
 * pid_t, pid, ...)); neither has a distinct COMPAT_SYSCALL_DEFINE (unlike
 * ptrace, whose compat_long_t args need special handling), so the i386
 * syscall table maps straight to the same sys_process_vm_{read,write}v --
 * the standard wrapper-generation machinery still emits both a native
 * (__x64_sys_*) and a compat (__ia32_sys_*) entry point from that one
 * definition, unpacking the pid from the same register slot the ptrace
 * probe above already established: di for native, bx for compat. */
static struct kprobe ac_kp_process_vm_readv;
static struct kprobe ac_kp_process_vm_readv32;
static struct kprobe ac_kp_process_vm_writev32;

static int ac_process_vm_pre(struct kprobe *p, struct pt_regs *regs)
{
    struct pt_regs *args = (struct pt_regs *)regs->di;
    bool is_compat = (p == &ac_kp_process_vm_readv32 ||
                       p == &ac_kp_process_vm_writev32);
    unsigned long raw_target;
    pid_t target;
    struct task_struct *t;
    char tcomm[AC_MAX_COMM] = "?";
    char ccomm[AC_MAX_COMM];
    bool protected_target, killed;
    unsigned int suppressed;
    int rc;

    /* Same nofault requirement as ac_ptrace_pre() above: `args` is only
     * as trustworthy as regs->di, and a raw dereference here runs in
     * atomic kprobe context where a bad address oopses the kernel. */
    if (is_compat) {
        if (ac_kread(&raw_target, &args->bx, sizeof(raw_target)))
            return 0;
    } else {
        if (ac_kread(&raw_target, &args->di, sizeof(raw_target)))
            return 0;
    }
    target = (pid_t)raw_target;

    if (target <= 0)
        return 0;

    /* Resolve the target once and compare thread groups directly, rather
     * than comparing raw pid numbers against current->pid: current->pid is
     * this *thread's* kernel-internal id, not what a non-leader thread's
     * own getpid() returns (that's the thread-group id, current->tgid) --
     * and either can additionally differ from the raw kernel id inside a
     * nested pid namespace. A numeric self-check against current->pid
     * would therefore mis-fire for a protected process's own worker
     * thread reading its own memory: target (its getpid()) != current->pid
     * (this thread's own tid), so it would fall through to the protection
     * check below, match (same thread group), and get itself denied and,
     * per the default kill policy, SIGKILLed by its own daemon. Comparing
     * resolved task_structs sidesteps pid-namespace translation and thread
     * vs. thread-group id entirely. */
    t = ac_find_task(target);
    if (!t)
        return 0;
    if (same_thread_group(t, current)) {
        put_task_struct(t);
        return 0;
    }
    protected_target = ac_is_protected_task_mm(t);
    if (protected_target)
        get_task_comm(tcomm, t);
    put_task_struct(t);
    if (!protected_target)
        return 0;

    get_task_comm(ccomm, current);
    if (ac_deny_event_allowed(&ac_deny_rl_vm, &suppressed)) {
        if (suppressed)
            ac_emit(AC_EV_PROCESS_VM, target, tcomm,
                    "%u further process_vm denial(s) not logged (rate limit)",
                    suppressed);
        ac_emit(AC_EV_PROCESS_VM, target, tcomm,
                "process_vm_%s by pid %d (%s) DENIED",
                (p == &ac_kp_process_vm_readv32 ||
                 p == &ac_kp_process_vm_readv) ? "readv" : "writev",
                current->pid, ccomm);
    }

    killed = READ_ONCE(ac_policy) & 0x1;
    if (killed)
        ac_schedule_kill(current);

    /* Neutralise the syscall: rewrite the pid slot in the frame to an
     * invalid value. find_get_task_by_vpid() only runs after the iovecs
     * are parsed but before any target memory is touched, so this fails
     * cleanly with -ESRCH and never copies a single byte to/from the
     * protected process. Written via ac_kwrite_long(), not a raw store --
     * see ac_ptrace_pre()'s neutralisation comment. */
    if (is_compat)
        rc = ac_kwrite_long(&args->bx, (unsigned long)-1);
    else
        rc = ac_kwrite_long(&args->di, (unsigned long)-1);

    if (rc) {
        /* See ac_ptrace_pre()'s identical fallback: should be unreachable
         * (same address ac_kread() just read successfully, on an
         * always-mapped-RW kernel stack page), but if the write ever
         * does fail, the pid slot is unchanged and process_vm_{read,
         * write}v may still run against the protected target. Escalate
         * unconditionally, regardless of ac_policy, since the primary
         * defense has already failed -- and skip the probed wrapper
         * synchronously (the same -ESRCH it would have failed with),
         * since the queued SIGKILL only lands after the syscall has run
         * and pool exhaustion can drop it outright. */
        pr_crit("anticheat: process_vm neutralisation write failed for target pid %d (%s) by pid %d (%s) -- killing caller\n",
                target, tcomm, current->pid, ccomm);
        if (!killed)
            ac_schedule_kill(current);
        ac_skip_syscall(regs, -ESRCH);
        return 1;
    }
    return 0;
}

/* Fork tracking: kretprobe on kernel_clone().  The ret handler receives the
 * new task's pid via regs_return_value().  (A plain kprobe post_handler runs
 * after the first instruction of the function, not after it returns, so it
 * cannot see the return value.) */
static int ac_clone_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    long child_pid = (long)regs_return_value(regs);
    struct task_struct *child;
    struct mm_struct *child_mm;
    pid_t cpid;
    char ccomm[AC_MAX_COMM];
    char pcomm[AC_MAX_COMM];

    if (child_pid <= 0)
        return 0;
    if (!ac_is_protected_current())
        return 0;

    child = ac_find_task((pid_t)child_pid);
    if (!child)
        return 0;

    /* CLONE_VM (e.g. pthread_create(), and vfork() until the child execs
     * or exits) makes the child share current's mm_struct pointer exactly
     * -- the registry entry for that mm already covers it, so there's
     * nothing to register. This is automatic by construction now that the
     * registry is keyed by address space: unlike the old task-keyed
     * registry, there's no separate CLONE_THREAD dedup check to
     * maintain here. Only a genuinely new mm (real fork()) needs its own
     * entry. */
    child_mm = get_task_mm(child);
    cpid = child->pid;
    get_task_comm(ccomm, child);
    put_task_struct(child);
    if (!child_mm)
        return 0;                  /* kernel thread, or already gone */
    if (child_mm == current->mm) {
        mmput_async(child_mm);     /* kretprobe context: atomic, no plain mmput() */
        return 0;
    }

    /* Hands the child_mm reference off to the workqueue; released there
     * (or in ac_schedule_prot_add_req() on kmalloc failure) via
     * mmput_async(), never a plain mmput() -- this handler runs in
     * kretprobe (atomic) context, same reasoning as ac_schedule_kill().
     * The real AC_EV_FORK/AC_EV_INFO event is emitted from the worker
     * once the actual registration outcome (including -ENOSPC) is known,
     * not here -- see ac_prot_add_worker(): an event claiming inherited
     * protection before the deferred registration has even run would be
     * exactly the kind of false claim the old synchronous code's comment
     * warned about. */
    /* Snapshot the parent's own comm once for both uses below (#19). */
    get_task_comm(pcomm, current);
    if (!ac_schedule_prot_add(child_mm, cpid, ccomm, current->pid,
                              pcomm,
                              ac_prot_jit_allowed_mm(current->mm)))
        ac_emit(AC_EV_INFO, cpid, ccomm,
                "child of protected pid %d (%s) NOT protected: registration "
                "request dropped (alloc failure)",
                current->pid, pcomm);
    return 0;
}

static struct kretprobe ac_kp_clone = {
    .kp = { .symbol_name = "kernel_clone" },
    .handler = ac_clone_ret,
    .maxactive = 128,
};

/* execve()/execveat() tracking: a kretprobe, not a plain pre-handler.
 * Unlike the old task-keyed registry -- where task_struct identity
 * survives exec, so a protected process needed zero registry work on its
 * own execve() -- the mm-keyed registry has to actively re-key on exec,
 * since execve() replaces current->mm via exec_mmap() while current->pid
 * stays the same. Without this, re-exec of an already-protected process
 * would silently drop protection.
 *
 * entry_handler runs before exec_mmap(), in the role the old pre_handler
 * played, and pins the *old* mm if it was protected. handler (the ret
 * probe) runs after the real syscall body returns -- on a successful
 * exec that's after exec_mmap() already installed the new mm, so
 * get_task_mm(current) there returns the *new* one and the rekey can be
 * queued. On a failed exec (nonzero return), current is unchanged and
 * still owns old_mm -- nothing to rekey, just drop the pin.
 *
 * CLONE_VM without CLONE_THREAD -- vfork(), posix_spawn()/system()/
 * popen() on a libc that uses it, a plain clone(CLONE_VM), or
 * clone(CLONE_VM | CLONE_PARENT) -- makes current->mm literally another
 * still-running process's mm_struct until this exec (or an exit)
 * releases it. If that shared mm is protected, dropping its entry once
 * this exec succeeds would permanently strip protection from the other
 * process and log a false "protected process exited" for it (#83).
 *
 * Who shares the mm is deliberately NOT inferred here: vfork_done misses
 * a plain clone(CLONE_VM) child, and real_parent->mm misses
 * clone(CLONE_VM | CLONE_PARENT), whose real_parent is the *caller's*
 * parent. Instead every exec of a protected mm pins it as old_mm and
 * queues a rekey, and ac_prot_add_worker() decides only after the new
 * image is registered: if old_mm still has users besides that pin,
 * someone is still running in it, so its entry stays and is dropped
 * organically by ac_mmu_release() once the last of them exits.
 *
 * The fork-race claim below keys on task identity for the same reason:
 * a pending fork-inherit request belongs to the forked process
 * (pr->new_pid, its tgid), not to whoever happens to share its mm, so a
 * CLONE_VM borrower's exec must not steal that request's handoff and
 * leave the forked process's own mm unregistered. */
struct ac_exec_entry_data {
    struct mm_struct *old_mm;
    int pin_slot;          /* ac_exec_pins[] index for old_mm, or -1 */
    /* Fork-then-exec race closure (#6): current->mm matched an in-flight
     * fork-inherit request in ac_pending_forks rather than an already-
     * registered entry in ac_prots[] -- see that list's comment. The
     * worker owns the post-exec handoff (it waits for ac_exec_ret() to
     * post the new mm into the request), so this reuses
     * jit_allowed/parent_pid/parent_comm rather than duplicating them;
     * pending_req/pending_id locate the claimed request for the handoff. */
    bool fork_race_inherit;
    struct ac_prot_add_req *pending_req; /* claimed request, still linked */
    int pending_id;                      /* req_id at claim time */
    bool jit_allowed;      /* meaningful if fork_race_inherit */
    pid_t parent_pid;
    char parent_comm[AC_MAX_COMM];
};

/* In-flight exec pins. The mmget() ac_exec_entry() takes on a protected
 * old_mm is only ever dropped by ac_exec_ret() (or the rekey work it
 * queues) -- and unregister_kretprobe() discards the return handlers of
 * instances still inside the syscall. An rmmod while a protected process
 * sits in execve() would therefore leak an mm_users reference, i.e. its
 * whole old address space (#28). Every pin is recorded here from entry
 * until the ret handler takes it over, so ac_unregister_kprobes() can drop
 * whatever is left once no handler can run any more.
 *
 * Sized for every exec kretprobe's instance pool at once (6 probes x
 * AC_EXEC_MAXACTIVE), so a free slot always exists; if one somehow
 * doesn't, the pin just goes untracked, which is the pre-#28 behavior. */
#define AC_EXEC_MAXACTIVE 64
#define AC_EXEC_PIN_MAX   (6 * AC_EXEC_MAXACTIVE)
static struct mm_struct *ac_exec_pins[AC_EXEC_PIN_MAX];
static DEFINE_SPINLOCK(ac_exec_pin_lock);

static int ac_exec_pin_track(struct mm_struct *mm)
{
    unsigned long flags;
    int i, slot = -1;

    spin_lock_irqsave(&ac_exec_pin_lock, flags);
    for (i = 0; i < AC_EXEC_PIN_MAX; i++) {
        if (!ac_exec_pins[i]) {
            ac_exec_pins[i] = mm;
            slot = i;
            break;
        }
    }
    spin_unlock_irqrestore(&ac_exec_pin_lock, flags);
    return slot;
}

static void ac_exec_pin_untrack(int slot)
{
    unsigned long flags;

    if (slot < 0)
        return;
    spin_lock_irqsave(&ac_exec_pin_lock, flags);
    ac_exec_pins[slot] = NULL;
    spin_unlock_irqrestore(&ac_exec_pin_lock, flags);
}

/* Process context, after every exec kretprobe is unregistered: no entry
 * or ret handler can touch ac_exec_pins[] any more, so whatever is still
 * recorded belongs to an exec whose ret handler will never run. */
static void ac_exec_pins_drop_all(void)
{
    unsigned int i, dropped = 0;

    for (i = 0; i < AC_EXEC_PIN_MAX; i++) {
        struct mm_struct *mm = ac_exec_pins[i];

        if (!mm)
            continue;
        ac_exec_pins[i] = NULL;
        mmput(mm);
        dropped++;
    }
    if (dropped)
        pr_info("dropped %u exec pin(s) still in flight at unload\n", dropped);
}

static int ac_exec_entry(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ac_exec_entry_data *d = (struct ac_exec_entry_data *)ri->data;

    d->old_mm = NULL;
    d->pin_slot = -1;
    d->fork_race_inherit = false;
    d->pending_req = NULL;
    d->pending_id = 0;
    /* Shared or not, a protected mm is always pinned as old_mm: whether
     * its entry may be dropped is decided by ac_prot_add_worker() from
     * old_mm's remaining users, not guessed here (#83, see above). */
    if (current->mm && ac_is_protected_mm(current->mm)) {
        d->old_mm = current->mm;
        mmget(d->old_mm);
        d->pin_slot = ac_exec_pin_track(d->old_mm);
        /* AC_EV_INFO, not AC_EV_EXEC -- this fires on every attempt,
         * before the outcome (success/failure/rekey result) is known.
         * ac_exec_ret()/ac_prot_add_worker() emit the one authoritative
         * AC_EV_EXEC for this exec once that outcome actually lands, so
         * emitting it here too would double-count every successful
         * re-exec of a protected process. */
        {
            char cur_comm[AC_MAX_COMM];

            get_task_comm(cur_comm, current);
            ac_emit(AC_EV_INFO, current->pid, cur_comm,
                    "execve() invoked (path is a user pointer, not resolved)");
        }
        return 0;
    }
    /* Not yet in ac_prots[] -- but a fork-inherit request queued for
     * exactly this mm may still be sitting on ac_wq (see ac_pending_forks'
     * comment). Claim it here so ac_prot_add_worker() waits for this
     * exec's handoff instead of registering the stale pre-exec mm.
     * The post_mm match covers a chained second exec before the worker
     * consumed the first handoff: the request still advertises the
     * previous handoff as current's mm, so re-claim it and let
     * ac_exec_ret() overwrite the handoff with the latest image. */
    {
        struct ac_prot_add_req *pr;
        unsigned long flags;

        spin_lock_irqsave(&ac_pending_fork_lock, flags);
        list_for_each_entry(pr, &ac_pending_forks, pending_link) {
            /* tgid, not just mm: a CLONE_VM borrower of the forked
             * process's mm must not claim its request (see above). */
            if ((pr->mm == current->mm && pr->new_pid == current->tgid) ||
                (pr->claimed && pr->post_mm == current->mm &&
                 pr->post_pid == current->tgid)) {
                pr->claimed = true;
                d->fork_race_inherit = true;
                d->pending_req = pr;
                d->pending_id = pr->req_id;
                d->jit_allowed = pr->jit_allowed;
                d->parent_pid = pr->src_pid;
                strscpy(d->parent_comm, pr->src_comm,
                        sizeof(d->parent_comm));
                break;
            }
        }
        spin_unlock_irqrestore(&ac_pending_fork_lock, flags);
    }
    return 0;
}

static int ac_exec_ret(struct kretprobe_instance *ri, struct pt_regs *regs)
{
    struct ac_exec_entry_data *d = (struct ac_exec_entry_data *)ri->data;
    long rc = (long)regs_return_value(regs);
    struct mm_struct *new_mm;
    /* Single snapshot for every current->comm use below (#19): the ret
     * probe runs after the new image is installed, but reading the
     * pointer repeatedly would still allow a torn log line if a
     * concurrent rename lands mid-handler. */
    char cur_comm[AC_MAX_COMM];

    get_task_comm(cur_comm, current);
    if (d->fork_race_inherit) {
        /* The worker for the original fork-inherit request is waiting on
         * this handoff (see ac_pending_forks' comment), so post the mm
         * current actually ended up with into the claimed request itself
         * -- no allocation, hence no failure mode here. Deliberately not
         * branched on rc: get_task_mm() reads current->mm as of *now*, so
         * on success that's the new post-exec image, and on failure
         * current->mm is unchanged and this simply finishes the
         * registration the original request would have done. A chained
         * second exec overwrites an unconsumed first handoff (dropping
         * its reference -- nothing ever registered it); the worker
         * always consumes the latest image, which is the only one that
         * still needs protection. */
        unsigned long flags;
        struct ac_prot_add_req *pr;
        struct mm_struct *drop = NULL;

        new_mm = get_task_mm(current);
        if (new_mm) {
            spin_lock_irqsave(&ac_pending_fork_lock, flags);
            list_for_each_entry(pr, &ac_pending_forks, pending_link) {
                if (pr == d->pending_req &&
                    pr->req_id == d->pending_id) {
                    drop = pr->post_mm;
                    pr->post_mm = new_mm;
                    pr->post_pid = current->pid;
                    get_task_comm(pr->post_comm, current);
                    new_mm = NULL;  /* reference transferred */
                    complete(&pr->handoff_done);
                    break;
                }
            }
            spin_unlock_irqrestore(&ac_pending_fork_lock, flags);
            if (drop)
                mmput_async(drop);  /* superseded chained handoff */
            if (new_mm) {
                /* The worker already resolved (and freed) the claimed
                 * request before this ran -- its timeout fallback
                 * registered the pre-exec mm, so queue a fresh request
                 * for the post-exec image. */
                if (!ac_schedule_prot_add(new_mm, current->pid,
                                          cur_comm, d->parent_pid,
                                          d->parent_comm, d->jit_allowed))
                    ac_emit(AC_EV_INFO, current->pid, cur_comm,
                            "child of protected pid %d (%s) exec'd but new "
                            "image NOT protected: registration request "
                            "dropped (alloc failure)",
                            d->parent_pid, d->parent_comm);
            }
        } else {
            /* Exiting already: nothing to hand off. Still wake the
             * worker if it is waiting so it falls back instead of
             * timing out. */
            spin_lock_irqsave(&ac_pending_fork_lock, flags);
            list_for_each_entry(pr, &ac_pending_forks, pending_link) {
                if (pr == d->pending_req &&
                    pr->req_id == d->pending_id) {
                    complete(&pr->handoff_done);
                    break;
                }
            }
            spin_unlock_irqrestore(&ac_pending_fork_lock, flags);
        }
        return 0;
    }

    if (!d->old_mm)
        return 0;
    /* This handler owns the pin from here on: every path below either
     * drops it or hands it to the rekey work. */
    ac_exec_pin_untrack(d->pin_slot);
    if (rc != 0) {
        mmput_async(d->old_mm);   /* exec failed: current still owns old_mm */
        return 0;
    }

    new_mm = get_task_mm(current);
    if (!new_mm || new_mm == d->old_mm) {
        /* Shouldn't happen on a successful exec, but don't leak the pin or
         * attempt a same-mm "rekey" if it somehow does. */
        mmput_async(d->old_mm);
        if (new_mm)
            mmput_async(new_mm);
        return 0;
    }
    if (!ac_schedule_prot_rekey(d->old_mm, new_mm, current->pid,
                                cur_comm,
                                ac_prot_jit_allowed_mm(d->old_mm)))
        ac_emit(AC_EV_INFO, current->pid, cur_comm,
                "protected pid %d re-exec'd but new image NOT protected: "
                "registration request dropped (alloc failure); old entry "
                "retained",
                current->pid);
    return 0;
}

static struct kretprobe ac_kp_execve = {
    .kp = { .symbol_name = "__x64_sys_execve" },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = AC_EXEC_MAXACTIVE,
};
static struct kretprobe ac_kp_execveat = {
    .kp = { .symbol_name = "__x64_sys_execveat" },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = AC_EXEC_MAXACTIVE,
};
static struct kretprobe ac_kp_execve32 = {
    /* Same reasoning as ac_kp_ptrace32 below: execve/execveat have distinct
     * COMPAT_SYSCALL_DEFINEs, so the ia32 syscall table entries resolve to
     * __ia32_compat_sys_execve[at], not the unused generic __ia32_sys_*
     * stub. */
    .kp = { .symbol_name = "__ia32_compat_sys_execve" },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = AC_EXEC_MAXACTIVE,
};
static struct kretprobe ac_kp_execveat32 = {
    .kp = { .symbol_name = "__ia32_compat_sys_execveat" },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = AC_EXEC_MAXACTIVE,
};

/* x32 ABI (CONFIG_X86_X32_ABI): a 64-bit task making an x32 execve (520)
 * or execveat (545) enters through the __x64_compat_sys_* stub, which
 * neither the native nor the ia32 probe above sits on -- an x32 re-exec
 * of a protected process would otherwise silently drop protection (#28).
 * The symbols only exist when the config is on; see ac_kretp_essential. */
static struct kretprobe ac_kp_execve_x32 = {
    .kp = { .symbol_name = "__x64_compat_sys_execve" },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = AC_EXEC_MAXACTIVE,
};
static struct kretprobe ac_kp_execveat_x32 = {
    .kp = { .symbol_name = "__x64_compat_sys_execveat" },
    .entry_handler = ac_exec_entry,
    .handler = ac_exec_ret,
    .data_size = sizeof(struct ac_exec_entry_data),
    .maxactive = AC_EXEC_MAXACTIVE,
};

static struct kretprobe *ac_kretprobes[] = {
    &ac_kp_clone, &ac_kp_execve, &ac_kp_execveat,
    &ac_kp_execve32, &ac_kp_execveat32,
    &ac_kp_execve_x32, &ac_kp_execveat_x32,
};
static bool ac_kretp_ok[ARRAY_SIZE(ac_kretprobes)];
static unsigned int ac_kretprobes_registered;

/* kretprobe maxactive overflow tracking (#7): a kretprobe has a fixed
 * pool of `maxactive` kretprobe_instance slots (128 for kernel_clone,
 * AC_EXEC_MAXACTIVE for each execve/execveat variant above). Under heavy fork/exec load --
 * a fork bomb, or just many threads execve()'ing at once -- that pool can
 * run out; the kernel's response is to silently count the miss in
 * kretprobe.nmissed and skip calling our handler entirely, with no
 * fallback and nothing in this module's own code path to notice. A missed
 * kernel_clone return means a forked child never gets ac_schedule_prot_add()
 * called for it, so it's permanently unregistered and unprotected --
 * exactly the same as if it had bypassed monitoring outright, except this
 * looks identical to "process was never protected in the first place"
 * from the daemon's side unless it's told otherwise.
 *
 * There's no notification hook for this in the kretprobe API -- nmissed is
 * just a counter the caller has to poll -- so ac_missed_check_worker()
 * below polls it periodically on ac_wq and emits AC_EV_FORK_DROPPED the
 * moment any registered probe's count moves, so the daemon can flag
 * incomplete coverage instead of silently assuming completeness.
 *
 * struct kretprobe.nmissed is an int bumped with a plain rp->nmissed++ on
 * the probe's miss path, so the poller loads it with READ_ONCE() (an
 * aligned-int load never tears; the accessor just stops the compiler from
 * merging/repeating it) and keeps its baseline at the same int width. The
 * delta is computed in the unsigned domain so a 32-bit wrap of a small
 * forward step still yields a small delta; a backwards step means the
 * counter was reset (re-registration zeroes nmissed), so the worker
 * rebaselines silently instead of emitting a ~4-billion false delta. */
static int ac_kretp_last_nmissed[ARRAY_SIZE(ac_kretprobes)];
static struct delayed_work ac_missed_check_work;
#define AC_MISSED_CHECK_INTERVAL_MS 5000

static void ac_missed_check_worker(struct work_struct *w)
{
    unsigned int i;

    for (i = 0; i < ARRAY_SIZE(ac_kretprobes); i++) {
        int missed, last;
        unsigned int delta;

        /* Plain stores in ac_register/unregister_kprobes() only run while
         * this worker is queued-but-never-running (init) or after it is
         * disabled and drained (teardown), so no concurrent access here. */
        if (!ac_kretp_ok[i])
            continue;
        missed = READ_ONCE(ac_kretprobes[i]->nmissed);
        last = ac_kretp_last_nmissed[i]; /* only this worker writes it */
        if (missed == last)
            continue;
        delta = (unsigned int)missed - (unsigned int)last;
        ac_kretp_last_nmissed[i] = missed;
        /* < 2^31 forward misses per 5s poll is the only physically
         * plausible step; a negative signed delta is a counter reset. */
        if ((int)delta < 0)
            continue;
        if (delta) {
            ac_emit(AC_EV_FORK_DROPPED, -1, "?",
                    "kretprobe %s missed %u invocation%s (maxactive=%d exhausted) -- affected fork/exec was not registered",
                    ac_kretprobes[i]->kp.symbol_name, delta,
                    delta == 1 ? "" : "s", ac_kretprobes[i]->maxactive);
        }
    }
    queue_delayed_work(ac_wq, &ac_missed_check_work,
                        msecs_to_jiffies(AC_MISSED_CHECK_INTERVAL_MS));
}

static struct kprobe ac_kp_ptrace = {
    .symbol_name = "__x64_sys_ptrace",
    .pre_handler = ac_ptrace_pre,
    .post_handler = ac_probe_post,
};
static struct kprobe ac_kp_ptrace32 = {
    /* ptrace has a distinct COMPAT_SYSCALL_DEFINE (unlike process_vm_readv/
     * writev below), so arch/x86/entry/syscalls/syscall_32.tbl wires the
     * ia32 ptrace slot to the compat entry point, not the generic
     * __ia32_sys_ptrace stub the plain SYSCALL_DEFINE also emits but that
     * no syscall table ever references -- a kprobe there would silently
     * never fire for a real 32-bit ptrace() call. */
    .symbol_name = "__ia32_compat_sys_ptrace",
    .pre_handler = ac_ptrace_pre,
    .post_handler = ac_probe_post,
};
static struct kprobe ac_kp_ptrace_x32 = {
    /* x32 ptrace (521) is wired to compat_sys_ptrace through its
     * __x64_compat_sys_ptrace stub. That stub unpacks the native register
     * layout (di/si), so ac_ptrace_pre() treats it like the native probe,
     * not like the ia32 one. process_vm_readv/writev need nothing extra:
     * their x32 numbers (539/540) point at the native __x64_sys_* entry. */
    .symbol_name = "__x64_compat_sys_ptrace",
    .pre_handler = ac_ptrace_pre,
    .post_handler = ac_probe_post,
};
static struct kprobe ac_kp_process_vm_readv = {
    .symbol_name = "__x64_sys_process_vm_readv",
    .pre_handler = ac_process_vm_pre,
    .post_handler = ac_probe_post,
};
static struct kprobe ac_kp_process_vm_readv32 = {
    .symbol_name = "__ia32_sys_process_vm_readv",
    .pre_handler = ac_process_vm_pre,
    .post_handler = ac_probe_post,
};
static struct kprobe ac_kp_process_vm_writev = {
    .symbol_name = "__x64_sys_process_vm_writev",
    .pre_handler = ac_process_vm_pre,
    .post_handler = ac_probe_post,
};
static struct kprobe ac_kp_process_vm_writev32 = {
    .symbol_name = "__ia32_sys_process_vm_writev",
    .pre_handler = ac_process_vm_pre,
    .post_handler = ac_probe_post,
};

static struct kprobe *ac_kprobes[] = {
    &ac_kp_ptrace, &ac_kp_ptrace32, &ac_kp_ptrace_x32,
    &ac_kp_process_vm_readv, &ac_kp_process_vm_readv32,
    &ac_kp_process_vm_writev, &ac_kp_process_vm_writev32,
};
static bool ac_kp_ok[ARRAY_SIZE(ac_kprobes)];  /* per-slot registration state */
static unsigned int ac_kprobes_registered;     /* count, for the log line */

/* Which probes carry a defense this module is actually claiming to
 * provide, as opposed to extending an existing one to a secondary ABI.
 *
 * Every probe here is attached by symbol name (__x64_sys_ptrace,
 * kernel_clone, ...), and register_kprobe() simply fails when the name
 * doesn't resolve -- a kernel that renames, inlines or drops one of these
 * (an ordinary thing to happen across versions, or under a different
 * config) leaves the corresponding defense silently absent while the
 * module still loads and reports itself healthy. The counts in the load
 * line don't help: an operator would have to know what the *expected*
 * counts are for their kernel to notice one is missing.
 *
 * The compat (__ia32_*) entries are essential exactly when
 * CONFIG_IA32_EMULATION is on, and the x32 (__x64_compat_sys_*) entries
 * exactly when CONFIG_X86_X32_ABI is on. Without the config the symbols
 * don't exist and neither does the ABI: a normal configuration, not a
 * degradation, so the failure stays a pr_info. With it, an unprobed entry
 * is a reachable bypass (any 64-bit task can issue int $0x80) and has to
 * be reported. Everything else failing means a documented
 * capability isn't there, and is reported as such -- loudly in the kernel
 * log, and as an AC_EV_INFO event so the daemon sees it in-band rather
 * than having to scrape dmesg. */
static const bool ac_kp_essential[ARRAY_SIZE(ac_kprobes)] = {
    true,                               /* ptrace */
    IS_ENABLED(CONFIG_IA32_EMULATION),  /* ptrace (compat) */
    IS_ENABLED(CONFIG_X86_X32_ABI),     /* ptrace (x32) */
    true,                               /* process_vm_readv */
    IS_ENABLED(CONFIG_IA32_EMULATION),  /* process_vm_readv (compat) */
    true,                               /* process_vm_writev */
    IS_ENABLED(CONFIG_IA32_EMULATION),  /* process_vm_writev (compat) */
};
static const bool ac_kretp_essential[ARRAY_SIZE(ac_kretprobes)] = {
    true,           /* kernel_clone -- fork inheritance */
    true, true,     /* execve, execveat -- exec rekey */
    IS_ENABLED(CONFIG_IA32_EMULATION),  /* execve (compat) */
    IS_ENABLED(CONFIG_IA32_EMULATION),  /* execveat (compat) */
    IS_ENABLED(CONFIG_X86_X32_ABI),     /* execve (x32) */
    IS_ENABLED(CONFIG_X86_X32_ABI),     /* execveat (x32) */
};

/* Essential probes that failed to register, for the degraded-mode report
 * in ac_init(). Empty when everything expected is in place.
 *
 * Kept as a list of names rather than one pre-joined string: the joined
 * form runs to ~200 bytes with every essential probe missing, and an
 * ac_emit() payload is AC_EVENT_DATA (128) bytes, so reporting it as a
 * single event would silently hand the daemon a truncated list. The
 * entries point at the .symbol_name string literals in the probe
 * definitions above, which have static storage duration, so nothing is
 * copied and nothing dangles. */
static const char *ac_degraded_names[ARRAY_SIZE(ac_kprobes) +
                                     ARRAY_SIZE(ac_kretprobes)];
static unsigned int ac_degraded_n;

static void ac_register_kprobes(void)
{
    unsigned int i;

    ac_degraded_n = 0;
    for (i = 0; i < ARRAY_SIZE(ac_kprobes); i++) {
        int ret = register_kprobe(ac_kprobes[i]);
        const char *name = ac_kprobes[i]->symbol_name;

        ac_kp_ok[i] = (ret == 0);
        if (ret == 0) {
            ac_kprobes_registered++;
            continue;
        }
        if (!ac_kp_essential[i]) {
            if (READ_ONCE(ac_verbose))
                pr_info("kprobe %s unavailable: %d (optional)\n", name, ret);
            continue;
        }
        pr_err("kprobe %s FAILED to register: %d -- the defense it provides is NOT active\n",
               name, ret);
        ac_degraded_names[ac_degraded_n++] = name;
    }
    for (i = 0; i < ARRAY_SIZE(ac_kretprobes); i++) {
        int ret = register_kretprobe(ac_kretprobes[i]);
        const char *name = ac_kretprobes[i]->kp.symbol_name;

        ac_kretp_ok[i] = (ret == 0);
        if (ret == 0) {
            ac_kretprobes_registered++;
            continue;
        }
        if (!ac_kretp_essential[i]) {
            if (READ_ONCE(ac_verbose))
                pr_info("kretprobe %s unavailable: %d (optional)\n", name, ret);
            continue;
        }
        pr_err("kretprobe %s FAILED to register: %d -- the defense it provides is NOT active\n",
               name, ret);
        ac_degraded_names[ac_degraded_n++] = name;
    }
}

static void ac_unregister_kprobes(void)
{
    unsigned int i;

    /* unregister only the probes that actually registered: a failed probe
     * (e.g. no IA32 support) must not be passed to unregister_kprobe() */
    for (i = 0; i < ARRAY_SIZE(ac_kprobes); i++)
        if (ac_kp_ok[i])
            unregister_kprobe(ac_kprobes[i]);
    ac_kprobes_registered = 0;
    memset(ac_kp_ok, 0, sizeof(ac_kp_ok));
    for (i = 0; i < ARRAY_SIZE(ac_kretprobes); i++)
        if (ac_kretp_ok[i])
            unregister_kretprobe(ac_kretprobes[i]);
    ac_kretprobes_registered = 0;
    memset(ac_kretp_ok, 0, sizeof(ac_kretp_ok));
    ac_exec_pins_drop_all();
}

/* ------------------------------------------------------------------ */
/* VMA scan (snapshot per file-description)                            */
/* ------------------------------------------------------------------ */
struct ac_fd_state {
    struct mutex lock;          /* serializes SCAN/MODS snapshot access:
                                 * a shared/dup'd fd must not race a GET
                                 * against a concurrent BEGIN/END */
    struct ac_vma_info *vmas;   /* SCAN snapshot */
    int resolved_pid;           /* host-namespace pid of the last SCAN_BEGIN
                                  * target, for ac_scan_begin.resolved_pid */
    unsigned long long starttime; /* /proc field 22, USER_HZ ticks since boot;
                                   * from the same pinned task as resolved_pid */
    unsigned int n_vmas;
    unsigned int rwx_count;
    unsigned int exec_count;
    unsigned int anon_exec_count;
    unsigned int truncated;
    struct ac_mod_info *mods;   /* MODS snapshot */
    unsigned int n_mods;
};

static void ac_free_fd_state(struct ac_fd_state *st)
{
    if (!st)
        return;
    kvfree(st->vmas);
    kvfree(st->mods);
    kfree(st);
}

/* Guards the check-then-set of file->private_data below. Without this,
 * two threads sharing one open file description (SCM_RIGHTS, or fork()
 * without O_CLOEXEC) calling SCAN_BEGIN/MODS_BEGIN concurrently for the
 * first time on that fd can both observe private_data == NULL, both
 * allocate, and race to publish -- the loser's ac_fd_state (and its
 * kvmalloc_array'd snapshot) is silently overwritten with nothing left
 * pointing at it, a permanent kernel memory leak, and its own BEGIN's
 * result becomes unreachable via the fd's later GET calls. Global, not
 * per-file: this only serializes the rare first-BEGIN-on-an-fd moment,
 * never the SCAN/MODS hot path, which already has its own per-state
 * st->lock below. */
static DEFINE_MUTEX(ac_fd_state_alloc_lock);

static struct ac_fd_state *ac_get_fd_state(struct file *file)
{
    /* Fast path: once published below, an fd's state never changes again
     * for the life of the fd, so every BEGIN after the first on a given
     * fd -- the overwhelming majority of calls -- can skip the global
     * lock entirely instead of serializing against every other fd's
     * first BEGIN too. The acquire pairs with the release store below:
     * seeing a non-NULL pointer here also guarantees this thread observes
     * every write (kzalloc's zeroing, mutex_init()) that happened-before
     * that store, on any CPU. */
    struct ac_fd_state *st = smp_load_acquire(&file->private_data);

    if (st)
        return st;

    mutex_lock(&ac_fd_state_alloc_lock);
    st = file->private_data;
    if (!st) {
        st = kzalloc(sizeof(*st), GFP_KERNEL);
        if (st) {
            mutex_init(&st->lock);
            /* Release store: publishes the pointer only after the state
             * it points to is fully initialized, so the fast-path load
             * above can never observe a partially-initialized
             * ac_fd_state. */
            smp_store_release(&file->private_data, st);
        }
    }
    mutex_unlock(&ac_fd_state_alloc_lock);
    return st;
}

static unsigned long long ac_module_size(const struct module *mod)
{
    unsigned long long size = 0;

    for_class_mod_mem_type(type, core)
        size += mod->mem[type].size;
    return size;
}

/* A plausible module entry: LIVE with a non-zero, sane text mapping.
 * Guards the mutex-less module walk against torn entries (module_mutex
 * is not exported; see ac_addr_in_module()'s comment for why the walk
 * itself is RCU-protected against *freed* ones).  A garbage entry with
 * base=0 and a huge size would otherwise make within_module_core() claim
 * every kernel address, poisoning both the hidden-module check and the
 * syscall plausibility filter.
 *
 * The MODULES_VADDR..MODULES_END range check guards against a subtler
 * problem than a torn entry: every walk site uses
 * ac_for_each_module_rcu(), which only stops once it circles back to
 * THIS_MODULE's own list node -- not the kernel's real (unexported)
 * `modules` list_head sentinel. A full walk necessarily passes through
 * that sentinel too, and it gets container_of()'d into a
 * `struct module *` as if it were a real entry, even though it isn't
 * embedded in one. Dereferencing
 * that bogus pointer reads whatever kernel global happens to sit at
 * that computed offset -- a real, reproduced KASAN global-out-of-bounds
 * (confirmed: lands inside a kernel workqueue global on one tested
 * layout). A genuine struct module always lives inside that module's
 * own core memory, which on x86-64 is allocated from
 * MODULES_VADDR..MODULES_END (arch/x86/include/asm/pgtable_64_types.h),
 * NOT the VMALLOC_START..VMALLOC_END range is_vmalloc_addr() tests --
 * that is exactly what is_vmalloc_or_module_addr() exists for. The
 * sentinel-derived pointer instead lands in the kernel's
 * statically-linked image, so the module-range test tells the two apart
 * without ever needing the sentinel's own (unexported) address.
 *
 * (#82: the previous is_vmalloc_addr() test rejected every real module
 * on x86-64, so ac_build_mod_snapshot() walked zero entries and the
 * hidden-module cross-check was silently dead.) */
static bool ac_module_layout_sane(const struct module *m)
{
    if (!is_vmalloc_or_module_addr(m))
        return false;
    if (!m->mem[MOD_TEXT].base || !m->mem[MOD_TEXT].size)
        return false;
    if (m->mem[MOD_TEXT].size > 0x40000000UL)   /* > 1 GiB text: bogus */
        return false;
    return true;
}

static bool ac_module_sane(const struct module *m)
{
    /* Layout first: it rejects the list head, whose ->state isn't one. */
    return ac_module_layout_sane(m) && m->state == MODULE_STATE_LIVE;
}

static int ac_build_vma_snapshot(struct ac_fd_state *st, int pid,
                                 int ref_pid, int emit_events)
{
    struct task_struct *task;
    struct mm_struct *mm;
    struct vm_area_struct *vma;
    unsigned int n = 0;
    unsigned int i;
    char *pathbuf;
    char tcomm[AC_MAX_COMM];

    kvfree(st->vmas);
    st->vmas = NULL;
    st->n_vmas = st->rwx_count = st->exec_count = st->anon_exec_count = st->truncated = 0;
    st->resolved_pid = 0;
    st->starttime = 0;

    task = ref_pid > 0 ? ac_find_task_in_ns_of(pid, ref_pid)
                        : ac_find_task(pid);
    if (!task)
        return -ESRCH;
    /* task_pid_nr(), not the caller-supplied `pid`: with ref_pid > 0,
     * `pid` is namespace-relative and meaningless for host-side
     * /proc/<pid>/... access -- the daemon needs this host pid for its
     * own --hash/--check-hooks/--check-preload/etc. work after
     * SCAN_BEGIN returns. Must be read before put_task_struct() below,
     * same reference-liveness reasoning as ac_find_task_in_ns_of()'s own
     * comment. */
    st->resolved_pid = task_pid_nr(task);
    /* Read this immutable per-task value while `task` is pinned; do not
     * re-resolve resolved_pid/pid afterward. */
    st->starttime = ac_task_starttime(task);
    get_task_comm(tcomm, task);
    mm = get_task_mm(task);
    put_task_struct(task);
    if (!mm)
        return -ESRCH;

    st->vmas = kvmalloc_array(AC_MAX_VMAS, sizeof(struct ac_vma_info),
                              GFP_KERNEL);
    if (!st->vmas) {
        pr_warn("scan: kvmalloc_array(%u, %zu) failed for pid %d\n",
                AC_MAX_VMAS, sizeof(struct ac_vma_info), pid);
        mmput(mm);
        return -ENOMEM;
    }

    /* Allocated once, before mmap_read_lock(), and reused for every
     * file-backed VMA's d_path() below. A per-VMA GFP_KERNEL kmalloc while
     * holding the *target* process's mmap_read_lock is a sleeping
     * allocation under another task's lock -- a lockdep/reclaim footgun,
     * and it needlessly extends how long that lock is held on a process
     * with many VMAs. Missing this buffer just means that VMA's path is
     * left empty; it never fails the whole scan. */
    pathbuf = kmalloc(PATH_MAX, GFP_KERNEL);

    mmap_read_lock(mm);
    VMA_ITERATOR(vmi, mm, 0);
    for_each_vma(vmi, vma) {
        struct ac_vma_info *vi;
        char *p;

        if (n >= AC_MAX_VMAS) {
            st->truncated = 1;
            break;
        }
        vi = &st->vmas[n];
        memset(vi, 0, sizeof(*vi));
        vi->start = vma->vm_start;
        vi->end = vma->vm_end;
        vi->offset = (unsigned long long)vma->vm_pgoff << PAGE_SHIFT;
        vi->flags = vma->vm_flags;
        if (vma->vm_file) {
            struct file *f = vma->vm_file;

            vi->is_file = 1;
            if (f->f_inode)
                vi->inode = f->f_inode->i_ino;
            if (pathbuf) {
                p = d_path(&f->f_path, pathbuf, PATH_MAX);
                if (!IS_ERR(p))
                    strscpy(vi->path, p, sizeof(vi->path));
            }
        }
        /* Count only here: the AC_EV_RWX/AC_EV_ANON_EXEC emits are deferred
         * until after mmap_read_unlock() below (#18) -- ac_emit() takes a
         * spinlock, wakes waiters, and formats text, none of which belongs
         * under the target's mmap lock. The stored vi fields
         * (flags/is_file/path) carry everything the deferred loop needs. */
        if ((vma->vm_flags & (VM_EXEC | VM_WRITE)) == (VM_EXEC | VM_WRITE))
            st->rwx_count++;
        if (!vi->is_file && (vma->vm_flags & VM_EXEC)) {
            /* No backing file at all -- legitimate executable code is always
             * backed by a file (the binary or a shared library) via mmap.
             * Also catches shellcode written to a RW mapping and then
             * mprotect()'d to R-X, which never trips the RWX check above
             * since W and X are never both set at the same instant.
             * vdso/vvar are expected, harmless members of this set (see the
             * AC_EV_ANON_EXEC comment in anticheat.h) -- the daemon alerts
             * on new entries appearing after a process is first observed,
             * not on the raw count. */
            st->anon_exec_count++;
        }
        if (vma->vm_flags & VM_EXEC)
            st->exec_count++;
        n++;
    }
    vma_iter_invalidate(&vmi);
    mmap_read_unlock(mm);
    mmput(mm);
    kfree(pathbuf);
    st->n_vmas = n;
    /* Deferred emits (#18): same conditions as the counting loop above,
     * re-derived from the snapshot (no vma/mm access -- the target's
     * mmap_read_lock is already released). Attributed to the resolved
     * host pid and its comm, like every other event: the caller-supplied
     * `pid` is namespace-relative when ref_pid is set. */
    if (emit_events) {
        for (i = 0; i < n; i++) {
            struct ac_vma_info *e = &st->vmas[i];

            if ((e->flags & (VM_EXEC | VM_WRITE)) == (VM_EXEC | VM_WRITE))
                ac_emit(AC_EV_RWX, st->resolved_pid, tcomm,
                        "RWX mapping [0x%llx-0x%llx] %s",
                        e->start, e->end,
                        e->path[0] ? e->path : "(anonymous)");
            if (!e->is_file && (e->flags & VM_EXEC))
                ac_emit(AC_EV_ANON_EXEC, st->resolved_pid, tcomm,
                        "anonymous executable mapping [0x%llx-0x%llx]",
                        e->start, e->end);
        }
    }
    return 0;
}

static int ac_build_mod_snapshot(struct ac_fd_state *st)
{
    struct module *mod;
    unsigned int n = 0;

    kvfree(st->mods);
    st->mods = NULL;
    st->n_mods = 0;

    /* Single pass with a hard cap.  module_mutex is not exported, so this
     * walk uses rcu_read_lock() instead (see ac_addr_in_module()'s comment
     * above for why that's a real liveness guarantee against concurrent
     * load/unload, not just best-effort).  A single pass still avoids the
     * count/fill mismatch and the heap overflow a two-pass walk could
     * cause when the list's *membership* changes between passes -- RCU
     * protects the memory of entries we do visit, not the list shape. */
    st->mods = kvmalloc_array(AC_MAX_MODS, sizeof(struct ac_mod_info),
                              GFP_KERNEL);
    if (!st->mods)
        return -ENOMEM;

    rcu_read_lock();
    ac_for_each_module_rcu(mod) {
        struct ac_mod_info *mi;

        if (!ac_module_sane(mod))
            continue;
        if (n >= AC_MAX_MODS)
            break;
        mi = &st->mods[n];
        /* memset first: name[]+size+state leaves 4 bytes of compiler
         * padding for 8-byte struct alignment that strscpy/direct field
         * assignment never touch. MODS_GET copies this struct to
         * userspace verbatim, so unzeroed padding is a real (if small)
         * kernel info leak -- same bug class as the GET_EVENTS fix above,
         * found by the same audit. */
        memset(mi, 0, sizeof(*mi));
        strscpy(mi->name, mod->name, sizeof(mi->name));
        mi->size = ac_module_size(mod);
        mi->state = mod->state;
        n++;
    }
    rcu_read_unlock();
    st->n_mods = n;
    return 0;
}

/* ------------------------------------------------------------------ */
/* ioctl / misc device                                                 */
/* ------------------------------------------------------------------ */
static long ac_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    void __user *uarg = (void __user *)arg;
    int ret = 0;

    /* ac_open() already gated this fd to a CAP_SYS_ADMIN caller, but that
     * check ran once, for whoever called open() -- it says nothing about
     * who's calling ioctl() now. A process can legitimately open a
     * privileged fd and then drop privileges for the rest of its life (a
     * completely normal pattern), or the fd can cross a privilege boundary
     * entirely via SCM_RIGHTS or an inherited exec(). Without rechecking
     * here, whoever ends up holding the fd keeps full access -- including
     * LOCK (pin the module permanently) and ADD_PROC/DEL_PROC (rewrite
     * protection state) -- regardless of their current privilege.
     *
     * ns_capable(&init_user_ns, ...), not plain capable(): capable()
     * checks the capability against current_cred()'s own user_ns, so a
     * process holding CAP_SYS_ADMIN only inside an unprivileged user
     * namespace (e.g. "root" in a container) would pass. This device
     * protects the host, so the check has to be against the host
     * (init) namespace specifically -- that's exactly what
     * ns_capable(&init_user_ns, ...) does, and is the kernel's own
     * documented idiom for "real root only" checks. */
    if (!ns_capable(&init_user_ns, CAP_SYS_ADMIN))
        return -EPERM;

    /* 32-bit compat callers share no ioctl layout with this LP64-only ABI
     * (see struct ac_vma_info.flags in anticheat.h: plain `unsigned long`
     * changes size between ILP32 and LP64, and there is no translation
     * layer). Fail closed with -ENOTTY instead of letting a compat caller
     * misparse the structures (#17). This is defense in depth: compat
     * ioctls are routed to ac_compat_ioctl() below, never here, so this
     * only fires if that routing ever changes. */
    if (in_compat_syscall())
        return -ENOTTY;

    switch (cmd) {
    case AC_IOCTL_STATUS: {
        struct ac_status st;

        memset(&st, 0, sizeof(st));
        st.version = AC_IOCTL_VERSION;
        st.syscall_table_addr = ac_syscall_table;
        st.active_procs = ac_protected_count();
        st.events_dropped = READ_ONCE(ac_dropped);
        st.locked = atomic_read(&ac_lock_count) > 0 ? 1 : 0;
        st.syscall_hook_count = READ_ONCE(ac_last_hook_count);
        st.kill_dropped = (unsigned int)atomic_read(&ac_kill_dropped);
        if (copy_to_user(uarg, &st, sizeof(st)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_ADD_PROC: {
        struct ac_proc_id a;

        if (copy_from_user(&a, uarg, sizeof(a)))
            return -EFAULT;
        ret = ac_add_prot_pid(&a);
        if (ret == 0 && READ_ONCE(ac_verbose))
            pr_info("protected pid %d (%s)\n", a.pid, a.comm);
        return ret;
    }
    case AC_IOCTL_DEL_PROC: {
        struct ac_proc_id d;
        struct task_struct *t;
        struct mm_struct *mm;

        if (copy_from_user(&d, uarg, sizeof(d)))
            return -EFAULT;
        t = d.ref_pid > 0 ? ac_find_task_in_ns_of(d.pid, d.ref_pid)
                           : ac_find_task(d.pid);
        if (!t)
            return -ESRCH;
        if (!ac_task_is_expected(t, &d)) {
            put_task_struct(t);
            return -ESTALE;
        }
        mm = get_task_mm(t);
        put_task_struct(t);
        if (!mm)
            return -ESRCH;
        /* Process context (ioctl): ac_del_prot_mm() sleeps
         * (mmu_notifier_unregister()). No-op if d.pid's mm isn't
         * currently registered. */
        ac_del_prot_mm(mm);
        mmput(mm);
        return 0;
    }
    case AC_IOCTL_SCAN_BEGIN: {
        struct ac_scan_begin b;
        struct ac_fd_state *st;

        if (copy_from_user(&b, uarg, sizeof(b)))
            return -EFAULT;
        st = ac_get_fd_state(file);
        if (!st) {
            pr_warn("scan: fd state alloc failed\n");
            return -ENOMEM;
        }
        mutex_lock(&st->lock);
        ret = ac_build_vma_snapshot(st, b.pid, b.ref_pid, b.emit_events);
        if (!ret) {
            b.resolved_pid = st->resolved_pid;
            b.starttime = st->starttime;
            b.n_vmas = st->n_vmas;
            b.rwx_count = st->rwx_count;
            b.exec_count = st->exec_count;
            b.anon_exec_count = st->anon_exec_count;
            b.truncated = st->truncated;
        }
        mutex_unlock(&st->lock);
        if (ret) {
            pr_warn("scan: build_vma_snapshot(pid=%d) = %d\n", b.pid, ret);
            return ret;
        }
        if (copy_to_user(uarg, &b, sizeof(b)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_SCAN_GET: {
        struct ac_scan_get g;
        struct ac_fd_state *st = smp_load_acquire(&file->private_data);
        int rc = 0;

        if (copy_from_user(&g, uarg, sizeof(g)))
            return -EFAULT;
        if (!st) {
            rc = -EINVAL;
        } else {
            mutex_lock(&st->lock);
            if (g.index >= st->n_vmas)
                rc = -EINVAL;
            else
                g.vma = st->vmas[g.index];
            mutex_unlock(&st->lock);
        }
        if (rc)
            return rc;
        if (copy_to_user(uarg, &g, sizeof(g)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_SCAN_END: {
        struct ac_fd_state *st = smp_load_acquire(&file->private_data);

        if (st) {
            mutex_lock(&st->lock);
            kvfree(st->vmas);
            st->vmas = NULL;
            /* Clear the whole snapshot, not just the array.  Dropping
             * ->vmas while leaving ->rwx_count and friends at the previous
             * scan's values leaves the fd state self-inconsistent: the
             * summary counters describe a snapshot that no longer exists,
             * and ->resolved_pid still names a process this fd is no longer
             * scanning (one that may since have exited and had its pid
             * recycled).  Nothing reads them outside SCAN_BEGIN today --
             * ac_build_vma_snapshot() resets them itself before refilling --
             * so this is not a live bug, but "END means ended" is the
             * invariant worth being able to rely on when a later reader
             * appears. */
            st->n_vmas = st->rwx_count = st->exec_count =
                st->anon_exec_count = st->truncated = 0;
            st->resolved_pid = 0;
            st->starttime = 0;
            mutex_unlock(&st->lock);
        }
        return 0;
    }
    case AC_IOCTL_CHECK_SYSCALLS: {
        struct ac_syscall_check c;

        ret = ac_check_syscalls(&c);
        if (ret)
            return ret;
        WRITE_ONCE(ac_last_hook_count, c.hooked);
        if (copy_to_user(uarg, &c, sizeof(c)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_MODS_BEGIN: {
        struct ac_fd_state *st;
        unsigned int count;

        st = ac_get_fd_state(file);
        if (!st)
            return -ENOMEM;
        mutex_lock(&st->lock);
        ret = ac_build_mod_snapshot(st);
        if (!ret)
            count = st->n_mods;
        mutex_unlock(&st->lock);
        if (ret)
            return ret;
        if (copy_to_user(uarg, &count, sizeof(count)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_MODS_GET: {
        struct ac_mod_get g;
        struct ac_fd_state *st = smp_load_acquire(&file->private_data);
        int rc = 0;

        if (copy_from_user(&g, uarg, sizeof(g)))
            return -EFAULT;
        if (!st) {
            rc = -EINVAL;
        } else {
            mutex_lock(&st->lock);
            if (g.index >= st->n_mods)
                rc = -EINVAL;
            else
                g.mod = st->mods[g.index];
            mutex_unlock(&st->lock);
        }
        if (rc)
            return rc;
        if (copy_to_user(uarg, &g, sizeof(g)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_MODS_END: {
        struct ac_fd_state *st = smp_load_acquire(&file->private_data);

        if (st) {
            mutex_lock(&st->lock);
            kvfree(st->mods);
            st->mods = NULL;
            st->n_mods = 0;
            mutex_unlock(&st->lock);
        }
        return 0;
    }
    case AC_IOCTL_GET_EVENTS: {
        /* kzalloc, not kmalloc: ac_drain_events() only fills events[0..count),
         * leaving events[count..AC_MAX_EVENTS) untouched. The ioctl below
         * copies the whole struct to userspace regardless of count, so an
         * un-zeroed allocation would leak whatever uninitialized kernel heap
         * data happened to be in that slab slot -- a real info-disclosure
         * bug (CWE-457/CWE-200), not just a style nit. Found during an
         * input-hardening audit of every ioctl handler, not by symptom. */
        struct ac_event_list *el = kzalloc(sizeof(*el), GFP_KERNEL);
        u64 removed_before;
        unsigned int block_ms;
        long wret;

        if (!el)
            return -ENOMEM;
        /* Only block_ms is actually read from the caller -- copy the
         * whole struct in anyway (matches every other ioctl handler's
         * copy_from_user pattern) rather than a targeted sub-field copy;
         * ac_peek_events() below fully overwrites count/dropped/events
         * regardless of whatever was in the input buffer. */
        if (copy_from_user(el, uarg, sizeof(*el))) {
            kfree(el);
            return -EFAULT;
        }
        block_ms = el->block_ms;
        if (block_ms > AC_GET_EVENTS_MAX_BLOCK_MS)
            block_ms = AC_GET_EVENTS_MAX_BLOCK_MS;

        /* Block *outside* ac_get_events_lock -- it only needs to be held
         * across the peek/copy/commit sequence below, and holding it
         * across a multi-hundred-millisecond sleep would need every
         * other concurrent GET_EVENTS caller to also block on the mutex
         * for no reason. wait_event_interruptible_timeout() re-checks
         * the condition itself on every wake-up, so this is a plain
         * racy hint, not something that needs ac_ring_lock held: the
         * actual, authoritative peek happens under the lock afterwards
         * regardless of why we stopped waiting. Deliberately the
         * *_interruptible_ variant, not a plain uninterruptible wait --
         * a caller (the daemon monitor loop) must stay killable/
         * signal-responsive while blocked here. */
        if (block_ms) {
            wret = wait_event_interruptible_timeout(ac_event_wq,
                        READ_ONCE(ac_ring_count) > 0,
                        msecs_to_jiffies(block_ms));
            if (wret < 0) {
                /* Interrupted by a signal -- propagate -ERESTARTSYS
                 * rather than silently falling through to an empty
                 * result, so the caller (and its signal handler, e.g.
                 * the daemon's SIGTERM/SIGINT stop request) actually
                 * gets to run instead of this ioctl swallowing it. */
                kfree(el);
                return (int)wret;
            }
        }

        /* Held across the full peek/copy/commit sequence: see
         * ac_get_events_lock's own comment for why ac_ring_lock alone
         * isn't enough to keep two overlapping GET_EVENTS calls from
         * both peeking and then both committing the same entries. */
        mutex_lock(&ac_get_events_lock);
        ac_peek_events(el, &removed_before);
        if (copy_to_user(uarg, el, sizeof(*el))) {
            mutex_unlock(&ac_get_events_lock);
            kfree(el);
            return -EFAULT;
        }
        ac_commit_events(el->count, removed_before);
        mutex_unlock(&ac_get_events_lock);
        kfree(el);
        return 0;
    }
    case AC_IOCTL_FLUSH_EVENTS:
        ac_drain_events(NULL);
        return 0;
    case AC_IOCTL_LIST_PROTECTED: {
        struct ac_prot_list pl;

        memset(&pl, 0, sizeof(pl));
        ret = ac_list_protected(&pl);
        if (ret)
            return ret;
        if (copy_to_user(uarg, &pl, sizeof(pl)))
            return -EFAULT;
        return 0;
    }
    case AC_IOCTL_LOCK: {
        int prev;

        /* Pin the module until a matching UNLOCK.  The reference is taken
         * globally (not per-fd), so the pin intentionally outlives the
         * locking process (crash, kill, or a CLI that opens/closes the
         * device).  Recovery is always possible: any CAP_SYS_ADMIN caller
         * can issue UNLOCK, which balances the count and releases the
         * reference.
         *
         * The reference is taken before the count is raised so the two can
         * never disagree in the direction that matters: UNLOCK's
         * atomic_dec_if_positive() must never module_put() a reference that
         * was not taken.  If the bound is hit we hand the reference straight
         * back. */
        if (!try_module_get(THIS_MODULE))
            return -EBUSY;
        prev = atomic_read(&ac_lock_count);
        do {
            if (prev >= AC_LOCK_MAX) {
                module_put(THIS_MODULE);
                return -EBUSY;
            }
        } while (!atomic_try_cmpxchg(&ac_lock_count, &prev, prev + 1));
        return 0;
    }
    case AC_IOCTL_UNLOCK:
        /* atomic_dec_if_positive() makes the check-and-decrement a single
         * atomic step, so two concurrent UNLOCKs racing a single LOCK can't
         * both observe a positive count and both call module_put().
         *
         * Unlocking an already-unlocked module returns success on purpose:
         * UNLOCK states a desired end state ("not pinned"), and the CLI's
         * `anticheat unlock` would otherwise fail whenever the module is
         * already unpinned -- including the common case of re-running it
         * after a crash that left no lock behind.  There is no per-fd
         * ownership to report a mismatch against, so there is nothing an
         * -EINVAL here would let a caller do differently. */
        if (atomic_dec_if_positive(&ac_lock_count) >= 0)
            module_put(THIS_MODULE);
        return 0;
    default:
        return -ENOTTY;
    }
}

static int ac_open(struct inode *inode, struct file *file)
{
    /* See ac_ioctl()'s identical check: ns_capable(&init_user_ns, ...)
     * so a container "root" with CAP_SYS_ADMIN only in its own user
     * namespace can't open this device at all. */
    if (!ns_capable(&init_user_ns, CAP_SYS_ADMIN))
        return -EPERM;
    file->private_data = NULL;
    return 0;
}

static int ac_release(struct inode *inode, struct file *file)
{
    /* Deliberately no module_put() here: the lock pin taken by
     * AC_IOCTL_LOCK is global and outlives this fd.  It is released by a
     * later AC_IOCTL_UNLOCK, which any privileged caller can issue. */
    ac_free_fd_state(file->private_data);
    file->private_data = NULL;
    return 0;
}

/* 32-bit compat ioctls (#17): this ABI is LP64-only (see
 * struct ac_vma_info.flags in anticheat.h) and has no .compat translation,
 * so reject compat callers explicitly with the same -ENOTTY the VFS would
 * return for a missing .compat_ioctl -- fail closed instead of silently
 * misparsing the structures. Native 64-bit callers are unaffected. */
static long ac_compat_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
    (void)file;
    (void)cmd;
    (void)arg;
    pr_warn_once("compat ioctl rejected: 32-bit ABI unsupported, use a 64-bit caller\n");
    return -ENOTTY;
}

static const struct file_operations ac_fops = {
    .owner = THIS_MODULE,
    .open = ac_open,
    .release = ac_release,
    .unlocked_ioctl = ac_ioctl,
    .compat_ioctl = ac_compat_ioctl,
};

static struct miscdevice ac_misc = {
    .minor = MISC_DYNAMIC_MINOR,
    .name = AC_DEV_NAME,
    .fops = &ac_fops,
};

/* ------------------------------------------------------------------ */
/* module lifecycle                                                    */
/* ------------------------------------------------------------------ */
/* Called from ac_exit() after ac_unregister_kprobes() and flush_workqueue()
 * (see there for why the flush must come first): no new clone/exec/ioctl
 * path can add or rekey an entry once the kprobes are gone and the
 * workqueue is drained (misc_deregister() already ran too, and .owner on
 * ac_fops means rmmod itself can't happen while any fd is open, so no
 * ioctl can be in flight either), so this only has to unwind what's
 * already there. mmu_notifier_unregister() sleeps -- module unload is
 * process context, so that's fine -- and invokes ac_mmu_release()
 * synchronously, which is what actually clears each slot and decrements
 * ac_prot_count; there's nothing left for this function to touch
 * directly.
 *
 * Marks each slot .removing under the same lock that reads it, same
 * reasoning as ac_del_prot_mm(): although nothing here can reuse a slot
 * out from under this loop (no producer of new entries is still reachable
 * at this point), a real process backing one of these mms can still exit
 * for real at the same moment, racing this function's mmu_notifier_
 * unregister() call against that mm's own exit_mmap(); marking .removing
 * costs nothing and keeps the invariant -- a slot only ever has one
 * in-flight unregister -- true everywhere, not just here by virtue of
 * unload ordering. */
static void ac_clear_protected(void)
{
    int i;

    for (i = 0; i < AC_PROT_MAX; i++) {
        unsigned long flags;
        struct mm_struct *mm = NULL;

        spin_lock_irqsave(&ac_prot_lock, flags);
        if (ac_prots[i].mm && ac_prots[i].mm != AC_PROT_RESERVED &&
            !ac_prots[i].removing) {
            mm = ac_prots[i].mm;
            ac_prots[i].removing = true;
        }
        spin_unlock_irqrestore(&ac_prot_lock, flags);

        if (!mm)
            continue;

        mmu_notifier_unregister(&ac_prots[i].notifier, mm);

        spin_lock_irqsave(&ac_prot_lock, flags);
        ac_prots[i].removing = false;
        spin_unlock_irqrestore(&ac_prot_lock, flags);
    }
}

/*
 * Load-time self-test (#94). Each check here stands for a detection that
 * reports "clean" when it is broken, so nothing else would show the failure.
 * An example is #82, where ac_module_sane() rejected every module and the
 * hidden-module check compared against an empty list.
 *
 * Call it after misc_register(), when everything it checks is set up. Each
 * failure goes to the kernel log and to the daemon. Returns their number.
 */
static unsigned int __init ac_self_test(void)
{
    struct module *m;
    unsigned int failed = 0, others = 0, sane = 0;

#define AC_SELF_TEST(ok, what)                                              \
    do {                                                                    \
        if (!(ok)) {                                                        \
            failed++;                                                       \
            pr_err("DEGRADED: self-test failed: %s\n", what);               \
            ac_emit(AC_EV_INFO, 0, "?",                                     \
                    "module loaded DEGRADED: self-test failed: %s", what);  \
        }                                                                   \
    } while (0)

    /* This module is certainly a real one, and it is always in the list. It
     * isn't LIVE until ac_init() returns, so check only its layout. */
    AC_SELF_TEST(ac_module_layout_sane(THIS_MODULE),
                 "module walk rejects real modules");

    /* The list's own head is always there as well, so a working walk visits
     * at least that. It can't demand a LIVE module: this one may be the
     * first that was loaded. */
    rcu_read_lock();
    ac_for_each_module_rcu(m) {
        if (m == THIS_MODULE)
            continue;
        others++;
        if (ac_module_sane(m))
            sane++;
    }
    rcu_read_unlock();
    AC_SELF_TEST(others, "module walk visits no other entry");

    /* A missing table is reported by the caller. */
    if (ac_syscall_table) {
        AC_SELF_TEST(ac_in_core_text(ac_anchor),
                     "known syscall handler isn't classified as core text");
        AC_SELF_TEST(ac_entry_bad((unsigned long)THIS_MODULE->mem[MOD_TEXT].base),
                     "module code is accepted as a syscall handler");
        AC_SELF_TEST(ac_syscall_baseline_ready &&
                     bitmap_full(ac_baseline_captured, __NR_syscalls),
                     "syscall handler baseline is incomplete");
    }
#undef AC_SELF_TEST

    if (!failed)
        pr_info("self-test passed (%u other live modules visible)\n", sane);
    return failed;
}

static int __init ac_init(void)
{
    int ret;
    bool degraded;

    /*
     * ac_schedule_kill() (see below) queues a tiny, non-blocking work item
     * (get_pid_task/send_sig/put_task_struct/put_pid/kfree — no sleeping,
     * no heavy CPU use) from kprobe context, i.e. atomic context, via
     * kmalloc(GFP_ATOMIC) + queue_work(). WQ_MEM_RECLAIM preserves
     * create_workqueue()'s guarantee of a rescuer thread so kill delivery
     * still makes forward progress under memory pressure. WQ_HIGHPRI gets
     * the kill dispatched ahead of ordinary work, which matters here since
     * this is the delivery path for terminating a process that just
     * attacked a protected one. WQ_UNBOUND is deliberately omitted rather
     * than passed: each work item is queued from the CPU that took the
     * kprobe hit, and bound (per-CPU) execution keeps that cache locality
     * without the NUMA/affinity machinery unbound queues carry, which
     * this queue has no use for. max_active 0 selects the kernel's
     * default cap (WQ_DFL_ACTIVE, 256), raising the limit from
     * create_workqueue()'s max_active of 1 -- ac_schedule_kill() allocates
     * a fresh ac_kill_req and queues it on every call, so concurrent
     * attacks can leave several kill work items in flight at once; that's
     * fine here since each one only touches its own independently-owned
     * pid, with no state shared between work items.
     */
    ac_wq = alloc_workqueue("anticheat",
                            WQ_MEM_RECLAIM | WQ_HIGHPRI | AC_WQ_PERCPU, 0);
    if (!ac_wq)
        return -ENOMEM;

    ac_prot_add_pool = mempool_create_kmalloc_pool(AC_PROT_MAX,
                                                    sizeof(struct ac_prot_add_req));
    if (!ac_prot_add_pool) {
        destroy_workqueue(ac_wq);
        return -ENOMEM;
    }
    ac_kill_pool = mempool_create_kmalloc_pool(16, sizeof(struct ac_kill_req));
    if (!ac_kill_pool) {
        mempool_destroy(ac_prot_add_pool);
        destroy_workqueue(ac_wq);
        return -ENOMEM;
    }

    ac_resolve_text_bounds();
    if (READ_ONCE(ac_verbose))
        pr_info("text bounds: stext=0x%lx etext=0x%lx\n", ac_stext, ac_etext);

    ac_syscall_table = ac_find_syscall_table();
    if (ac_syscall_table) {
        pr_info("syscall table located at 0x%lx\n", ac_syscall_table);
        ac_capture_syscall_baseline();
    } else {
        pr_warn("syscall table not located; syscall integrity checks disabled\n");
    }

    ac_register_kprobes();

    INIT_DELAYED_WORK(&ac_missed_check_work, ac_missed_check_worker);
    queue_delayed_work(ac_wq, &ac_missed_check_work,
                        msecs_to_jiffies(AC_MISSED_CHECK_INTERVAL_MS));

    ret = misc_register(&ac_misc);
    if (ret) {
        pr_err("misc_register failed: %d\n", ret);
        /* Disable (not just cancel) the self-requeueing poller first: it
         * reads ac_kretprobes[]/ac_kretp_ok[] below, and a concurrent
         * requeue after cancel_delayed_work_sync() returns would outlive
         * the flush/destroy. disable_*_sync() drains an in-flight
         * iteration and makes any further queue attempt a no-op. */
        disable_delayed_work_sync(&ac_missed_check_work);
        ac_unregister_kprobes();
        /* A clone/exec could in principle have fired between
         * ac_register_kprobes() and here and queued deferred registry
         * work; drain it before tearing the workqueue down (see the same
         * reasoning in ac_exit() below). */
        flush_workqueue(ac_wq);
        mempool_destroy(ac_kill_pool);
        mempool_destroy(ac_prot_add_pool);
        destroy_workqueue(ac_wq);
        return ret;
    }

    /* Any reason the module is running with less than its full set of
     * defenses. Every source has to feed the load line below, or the two
     * channels contradict each other: a missing syscall table emits a
     * "loaded DEGRADED" event to the daemon, so an untagged load line in
     * dmesg would tell an operator the opposite of what the daemon was
     * being told. */
    degraded = ac_degraded_n || !ac_syscall_table;
    if (ac_self_test())
        degraded = true;

    if (ac_degraded_n) {
        char list[256];
        unsigned int used = 0, i;

        /* Loud on both channels: the kernel log for an operator reading
         * dmesg, and the event ring so the daemon reports degraded
         * coverage in-band instead of assuming a module that loaded is a
         * module that works. Deliberately not a load failure -- the
         * remaining defenses are still worth having, and refusing to load
         * outright would leave a kernel with one renamed symbol with no
         * protection at all rather than most of it. */
        for (i = 0; i < ac_degraded_n; i++)
            used += scnprintf(list + used, sizeof(list) - used,
                              "%s%s", used ? ", " : "", ac_degraded_names[i]);
        pr_err("DEGRADED: probes unavailable (%s) -- the corresponding defenses are NOT active on this kernel\n",
               list);

        /* One event per probe, not one event carrying the joined list: an
         * ac_emit() payload is AC_EVENT_DATA (128) bytes and the joined
         * list reaches ~200, so a single event would truncate and tell the
         * daemon about only the first few probes -- the rest would look
         * healthy. Each name is carried with its position so a consumer
         * can tell a complete report from a dropped one (the ring drops
         * oldest-first under pressure). */
        for (i = 0; i < ac_degraded_n; i++)
            ac_emit(AC_EV_INFO, 0, "?",
                    "module loaded DEGRADED (%u/%u): probe %s unavailable; corresponding defense inactive",
                    i + 1, ac_degraded_n, ac_degraded_names[i]);
    }
    if (!ac_syscall_table)
        ac_emit(AC_EV_INFO, 0, "?",
                "module loaded DEGRADED: syscall table not located; syscall integrity checks inactive");

    pr_info("loaded (policy=0x%x, %u kprobes, %u kretprobes, %u protected slots)%s\n",
            ac_policy, ac_kprobes_registered, ac_kretprobes_registered,
            AC_PROT_MAX, degraded ? " [DEGRADED]" : "");
    return 0;
}

static void __exit ac_exit(void)
{
    misc_deregister(&ac_misc);
    /* Same ordering as the init-failure path above: the poller dereferences
     * the kretprobes, so disable and drain it before unregistering them. */
    disable_delayed_work_sync(&ac_missed_check_work);
    ac_unregister_kprobes();
    /* ac_unregister_kprobes() stops new deferred add/rekey work from being
     * queued, but doesn't wait for work already in flight (queued by a
     * clone/exec that fired moments before unload) to finish running --
     * that work calls ac_add_prot_mm()/ac_del_prot_mm(), mutating
     * ac_prots[] concurrently with ac_clear_protected() below unless it's
     * drained first. */
    flush_workqueue(ac_wq);
    ac_clear_protected();
    /* ac_clear_protected() can itself race a genuinely-live protected
     * process exiting for real at the same moment: ac_mmu_release() would
     * see the organic (non-caller-initiated) case for that slot and queue
     * an ac_prot_release_worker() onto ac_wq to finish the mmdrop() it
     * owes. destroy_workqueue() expects an already-drained queue, so flush
     * once more here to catch exactly that. */
    flush_workqueue(ac_wq);
    destroy_workqueue(ac_wq);
    /* Safe only now: mempool_destroy() requires every element already
     * returned, and the two flush_workqueue() calls above guarantee every
     * ac_prot_add_worker() that could still be holding one has already run
     * to completion and freed it back. (ac_prot_release_worker() holds no
     * pool element at all any more -- its work_struct is embedded in the
     * registry slot -- but the same flushes are what guarantee it has
     * finished touching ac_prots[] before this point.) */
    mempool_destroy(ac_kill_pool);
    mempool_destroy(ac_prot_add_pool);
    pr_info("unloaded\n");
}

module_init(ac_init);
module_exit(ac_exit);

MODULE_LICENSE("Dual MIT/GPL");
MODULE_AUTHOR("kernel-anticheat project");
MODULE_DESCRIPTION("Kernel-mode anticheat: syscall/module integrity, "
                   "process protection, ptrace denial, RWX scan");
MODULE_VERSION("1.0.0");
