/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * fuzz_elf.c -- libFuzzer harness for elf_find_symbol_offset() /
 * elf_vaddr_to_file_off() in anticheat_daemon.c (#34 follow-up).
 *
 * The ELF symbol parser runs on library files a target process mapped
 * -- named by attacker-influenced /proc/<pid>/maps content -- inside
 * the privileged core, using only pread(). Of the three parsers this
 * harness covers, it is the most complex (section headers, string
 * tables, symbol table, program headers, with multiple size caps that
 * were added after individual truncation bugs: see #29 in the parser),
 * so it is the one whose crash rate matters most for the #34 roadmap
 * order (ELF worker is slated before environ).
 *
 * The parser is fd-based, so each input is staged into an anonymous
 * memfd and parsed from there; pread() offsets behave identically to a
 * real file. Two symbol names are looked up (the real render-hook
 * target and a short generic one) plus a direct vaddr translation with
 * an input-derived address.
 *
 * Build: make fuzz-elf   (needs clang; see test/fuzz/README.md)
 * Run:   ./test/fuzz_elf <elf-corpus-dir> -max_total_time=60
 *        (generate the seed corpus first: make fuzz-elf-seed)
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#define main ac_daemon_unused_main
#include "../../src/anticheat_daemon.c"
#undef main

#include <sys/mman.h>	/* memfd_create() under _GNU_SOURCE (no <sys/memfd.h> in glibc) */

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    struct ac_elf_loc loc;
    uint64_t sym_size = 0, vaddr = 0;
    Elf64_Ehdr eh;
    size_t off = 0;
    int fd;

    if (size == 0)
        return 0;

    fd = memfd_create("ac_fuzz_elf", MFD_CLOEXEC);
    if (fd < 0)
        return 0;
    while (off < size) {
        ssize_t n = pwrite(fd, data + off, size - off, (off_t)off);

        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        off += (size_t)n;
    }
    if (off == size) {
        (void)elf_find_symbol_offset(fd, "vkQueuePresentKHR", &loc,
                                     &sym_size);
        (void)elf_find_symbol_offset(fd, "puts", &loc, &sym_size);

        /* Direct vaddr translation with an ehdr and address taken
         * from the input itself (both are attacker-chosen fields in
         * a crafted library file). */
        if (size >= sizeof(eh) && size >= sizeof(vaddr)) {
            memcpy(&eh, data, sizeof(eh));
            memcpy(&vaddr, data, sizeof(vaddr));
            (void)elf_vaddr_to_file_off(fd, &eh, vaddr, &loc);
        }
    }
    close(fd);
    return 0;
}
