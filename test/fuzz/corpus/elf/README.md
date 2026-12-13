# Committed ELF regression seeds

Minimized ELF inputs that reproduce a fixed parser bug (or cover a
path the generated seed misses) live here as `*.so` files with
descriptive names — binary files are expected in this directory,
unlike the text corpora for the other harnesses.

They are consumed by `make fuzz-elf-seed`, which copies them into the
generated corpus at `test/fuzz/corpus-build/elf/` next to `seed.so`
(so per-push CI, which fuzzes that directory, runs them), and by the
nightly workflow's corpus preparation, which copies the whole
generated directory into the live corpus.

This README itself is not fuzzed: consumers glob `*.so` only.
