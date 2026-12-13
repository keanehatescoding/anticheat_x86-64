/*
 * SPDX-License-Identifier: MIT OR GPL-2.0-only
 *
 * elf_seed.c -- tiny shared library compiled (make fuzz-elf-seed) into
 * the ELF fuzz harness's seed corpus. It only needs to be a valid
 * ELF64 shared object whose .dynsym carries the symbol names
 * fuzz_elf.c looks up; the contents are irrelevant. Generating it at
 * build time keeps a binary blob out of git while giving libFuzzer a
 * structurally-valid starting point (valid ELF mutations explore much
 * deeper than random bytes).
 */

int vkQueuePresentKHR(void)
{
    return 0;
}

int puts(const char *s)
{
    (void)s;
    return 0;
}

const char ac_fuzz_seed_string[] = "ac_fuzz_seed";
