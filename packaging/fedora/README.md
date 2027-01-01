# Fedora / RPM packaging

`hypranticheat.spec` is a standard rpmbuild spec producing the same
`hypranticheat` / `hypranticheat-dkms` / `hypranticheat-server` split as the AUR (`packaging/aur/`)
and Debian (`packaging/debian/`) packages.

## Building

```sh
rpmdev-setuptree                      # once, if not already done
spectool -g -R hypranticheat.spec     # fetches Source0 into ~/rpmbuild/SOURCES
rpmbuild -ba hypranticheat.spec
```

(`spectool` is part of `rpmdevtools`.) `Source0` points at the same
tag-pinned GitHub release tarball the AUR `PKGBUILD` uses — this only
resolves once the version in the spec is actually tagged upstream (see
`RELEASING.md`). To build before a tag exists, generate a local tarball
the same way the AUR README describes for testing. Run both commands from the
root of the repository:

```sh
git archive --format=tar --prefix=anticheat_x86-64-<version>/ HEAD \
    | gzip > ~/rpmbuild/SOURCES/v<version>.tar.gz
rpmbuild -ba packaging/fedora/hypranticheat.spec
```

## Split package

Same split, for the same reason (each can be reinstalled or
rebuilt independently):

- **`hypranticheat`** — the userspace daemon/CLI (`anticheat`), docs, and
  the `/var/lib/anticheat/baselines` state directory.
- **`hypranticheat-dkms`** — the kernel module source, registered with
  DKMS by the `%post`/`%preun` scriptlets. The build and Secure Boot
  enrollment steps are in `scripts/dkms-helper.sh`, shared with the other
  packages and `scripts/dkms-install.sh`. Fedora packaging guidelines
  forbid interactive scriptlets, so `%post` never prompts for enrollment;
  it only prints the `mokutil --import` command to run. See
  `%description dkms` in the spec.
- **`hypranticheat-server`** — the ban-pipeline report server, only needed
  on the machine that collects reports. See "Deployment" in the main README.

`x86-64` only (`ExclusiveArch: x86_64`) — see README.md's "Build" section
for why.

## Testing

`scripts/packaging-smoke.sh fedora` builds, lints, installs, exercises and
removes these packages in a throwaway container (the command is at the top
of the script). `.github/workflows/packaging.yml` runs it on every pull
request. DKMS really builds and signs the module there, against Fedora's
`kernel-devel`.

Not covered, because a container can't: loading the module, enrolling a
key in real Secure Boot firmware (a stand-in `mokutil` checks when it is
called), and running the report server under systemd.

`hypranticheat.rpmlintrc` lists the `rpmlint` findings that are intentional.
