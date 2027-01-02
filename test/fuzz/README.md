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
| `fuzz_manifest.c` | `ac_parse_layer_manifest()`, `ac_vklayer_worker_handle()` (incl. UTF-8 sanitization) — plus property assertions: every honest worker reply passes the parent's strict validator (`ac_vklayer_output_valid`), worker and in-process parsing agree on the result, every layer that a separate model of the Vulkan loader's parser finds is reported, and a disable variable that would be looked up is the one the model finds for that layer | 64 KiB (`AC_MANIFEST_MAX_BYTES`) |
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
  harness, about a minute of fuzzing total plus build time, starting
  from the committed seeds. A sanitizer abort fails the job. This job
  (`parser fuzz harnesses (libFuzzer, ASan/UBSan)`) is intentionally
  **not** a required status check — the `protect-master` ruleset
  requires only CodeRabbit, claude-review, `userspace build + mock
  suite`, and `kernel module build (linux-6.12 headers)`; do not add
  the fuzz job to the ruleset. A 20-second fuzz run is nondeterministic
  by nature, and a finding is triaged as a bug report (below), not a
  merge gate.
- Nightly (`.github/workflows/fuzz.yml`): 600 s per harness, or a
  `workflow_dispatch` input of your choosing. Coverage accumulates
  across runs: the evolved corpus (seeded from the committed corpora,
  then layered with the cache) is persisted only via `actions/cache`
  (keyed by date + run id + attempt, restored from the most recent
  entry via `restore-keys`), so each night starts from everything
  previous nights discovered. It is deliberately never uploaded as a
  downloadable artifact, but the cache is **not private storage**: it
  is not a confidentiality boundary. Caches created on the default
  branch can be restored by pull-request workflows, including ones
  from forks, if the workflow is allowed to run. A nightly crash also
  prints its sanitizer stack in a public job log, which already
  discloses the bug's location and type, so corpus confidentiality
  cannot be promised in the first place. See step 6 under Triaging
  for the real posture and cleanup.
  Crashing inputs are uploaded as the `parser-fuzz-crashes` artifact
  on failure (7-day retention; the per-push job uploads PR runs only
  — see step 6 under Triaging).

## Triaging a crash

1. Reproduce deterministically: `./test/fuzz_manifest crash-<sha1>`
   (libFuzzer prints the exact command; ASan/UBSan abort with a stack).
2. Minimize: add `-minimize_crash=1 -runs=100000` and keep the
   minimized output.
3. Report it privately if it is a parser bug: a memory-safety bug (or
   a violated `fuzz_manifest` property) in code that parses
   untrusted input in the daemon is a security vulnerability under
   `SECURITY.md` — use its private vulnerability reporting with the
   minimized input attached and the sanitizer report / violated
   property, and do not file a public issue with the reproducer.
   Public issues are for non-security failures (harness bugs, build
   breakage). If it is a real parser bug, fix the parser, then commit
   the minimized input as a regression seed under the matching
   `corpus/` directory in the same PR.
4. Promoting inputs: a minimized crash/regression input belongs in the
   committed `corpus/<harness>/` seeds (descriptive filename, committed
   with its fix so it runs as a regression test forever). For ELF that
   means a binary `*.so` under `corpus/elf/` — `make fuzz-elf-seed`
   copies those into the generated corpus per-push CI fuzzes, and the
   nightly preparation copies them into the live corpus (see
   `corpus/elf/README.md`). Do not commit the nightly evolved corpus
   wholesale — the Actions cache carries it (there is no corpus
   artifact to recover it from); promote individual units only
   deliberately, e.g. a minimized reproducer or a unit covering a
   path the seeds miss.
5. A crash that only reproduces under a mis-set-up harness (e.g.
   environ input without the terminating NUL production guarantees)
   is a harness bug — fix the harness, not the parser.
6. Failed nightly runs are security reports until proven otherwise.
   The `parser-fuzz-crashes` artifact and the sanitizer stack trace
   in the job log are readable by any signed-in GitHub user while
   they exist (this repo is public), so a nightly crash would
   disclose an unpatched bug. Cleanup after a failed nightly
   sanitizer crash, in this order:
   1. Disable the schedule and stop anything queued or running:
      `gh workflow disable fuzz.yml`, then `gh run cancel` for each
      in-progress or queued run. **The schedule must stay off until
      the fix lands** (re-enabled last, below): a run that started
      before cleanup can restore the crash-bearing corpus, hit the
      same input, and re-save the corpus or upload a fresh crash
      artifact, undoing the deletion. (The workflow now saves the
      corpus only when the fuzz step succeeds, so a failed run
      writes no cache -- but an already-queued run can still start
      and succeed.)
   2. Report it privately per `SECURITY.md` (step 3 above).
   3. Delete the failed run (its logs and crash artifact) and any
      run that started in between (maintainers can).
   4. Delete every corpus cache: `gh cache delete --all`, or each
      `parser-fuzz-corpus-*` key. The corpus rebuilds from the
      committed seeds and only loses accumulated coverage.
   5. Re-enable the workflow (`gh workflow enable fuzz.yml`) only
      after the fix is merged.
   Posture, stated plainly: the Actions cache is not confidential
   storage. Caches created on the default branch can be restored by
   pull-request workflows, including ones from forks, if the workflow
   is allowed to run. The exposure from an earlier snapshot is
   narrow — it only holds an input that crashes the parser if a later
   parser change made it crash, and that change is public in the
   commit history anyway; a newly discovered latent crash input is
   not in any earlier snapshot. But a nightly crash log is public, so
   the disclosure clock effectively starts when the nightly log
   appears: report privately and fix quickly. Don't promise more than
   that. Crash artifacts carry a 7-day retention (nightly, and
   per-push uploads are PR-only, where a crash is almost certainly a
   regression the PR introduced).
