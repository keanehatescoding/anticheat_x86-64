# Parser fuzz harnesses

libFuzzer harnesses (AddressSanitizer + UndefinedBehaviorSanitizer) for the
three parsers in `src/anticheat_daemon.c` that consume
attacker-influenced bytes inside the privileged core. They are the
#34 follow-up's first slice: finding memory bugs in these parsers
directly is worth more than guessing which one to isolate next, and a
crash found here is a privileged-process compromise that worker
isolation is meant to contain.

| Harness | Parser under test | Production cap mirrored |
|---|---|---|
| `fuzz_manifest.c` | `json_extract_string()`, `json_extract_disable_env_ex()`, `ac_layer_from_manifest_monolithic()`, `ac_vklayer_worker_handle()` (incl. UTF-8 sanitization) | 64 KiB (`AC_MANIFEST_MAX_BYTES`) |
| `fuzz_environ.c` | `ac_parse_environ_buf()` (+ `ac_fmt_environ_warning()` notes) | 256 KiB (`AC_ENVIRON_BUF`) |
| `fuzz_elf.c` | `elf_find_symbol_offset()`, `elf_vaddr_to_file_off()` | 1 MiB input; parser-internal caps apply as in prod |

No privileges are needed. Seed corpora live in `corpus/manifest/` and
`corpus/environ/` (environ seeds are newline-separated text; the
harness rewrites `\n` to `\0` so the parser sees the exact
NUL-separated shape `/proc/<pid>/environ` provides). The ELF seed is a
tiny shared library compiled from `elf_seed.c` by `make fuzz-elf-seed`
into `corpus-build/elf/` — generated, not committed, so no binary blob
sits in git. `manifest.dict` / `environ.dict` teach libFuzzer the
structural tokens of each format.

## Build and run

Needs clang (libFuzzer and `-fsanitize=fuzzer` are clang-only); the
regular `make ci` suite stays gcc-only and does not build these.

```sh
make fuzz-manifest fuzz-environ fuzz-elf fuzz-elf-seed

# Run the seed corpora only (no mutation):
./test/fuzz_manifest test/fuzz/corpus/manifest -dict=test/fuzz/manifest.dict -runs=0

# Fuzz one harness for 60 seconds:
./test/fuzz_manifest test/fuzz/corpus/manifest -dict=test/fuzz/manifest.dict \
    -max_total_time=60 -max_len=65536
./test/fuzz_environ test/fuzz/corpus/environ -dict=test/fuzz/environ.dict \
    -max_total_time=60 -max_len=262144
./test/fuzz_elf test/fuzz/corpus-build/elf \
    -max_total_time=60 -max_len=1048576
```

libFuzzer writes newly discovered corpus units back into the corpus
directory it is given. For long local runs, copy a seed corpus to a
scratch directory first and fuzz that; promote individual files into
`corpus/` deliberately (a minimized crash regression seed belongs
there; thousands of generated units do not).

## CI budgets

- Per-push (`.github/workflows/ci.yml`, `parser-fuzz` job): 20 s per
  harness, about a minute of fuzzing total plus build time. A
  sanitizer abort fails the job.
- Nightly (`.github/workflows/fuzz.yml`): 600 s per harness, or a
  `workflow_dispatch` input of your choosing. Crashing inputs are
  uploaded as the `parser-fuzz-crashes` artifact on failure.

## Triaging a crash

1. Reproduce deterministically: `./test/fuzz_manifest crash-<sha1>`
   (libFuzzer prints the exact command; ASan/UBSan abort with a stack).
2. Minimize: add `-minimize_crash=1 -runs=100000` and keep the
   minimized output.
3. File an issue with the minimized input attached and the sanitizer
   report. If it is a real parser bug, fix the parser, then commit the
   minimized input as a regression seed under the matching `corpus/`
   directory in the same PR.
4. A crash that only reproduces under a mis-set-up harness (e.g.
   environ input without the terminating NUL production guarantees)
   is a harness bug — fix the harness, not the parser.
