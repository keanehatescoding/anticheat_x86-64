# AUR packaging

`PKGBUILD` + `hypranticheat-dkms.install` here are a working copy kept in
this repo for review/CI purposes; the actual AUR package is maintained in
its own separate git repo (`ssh://aur@aur.archlinux.org/hypranticheat.git`),
which AUR requires — pushing to *this* repo does not publish anything to
AUR. See `RELEASING.md` at the repo root for the update procedure.

## Split package

- **`hypranticheat`** — the userspace daemon/CLI (`anticheat`), docs, and
  the `/var/lib/anticheat/baselines` state directory.
- **`hypranticheat-dkms`** — the kernel module source, registered with
  DKMS by the pacman hooks in `hypranticheat-dkms.install`. The build and
  Secure Boot enrollment steps are in `scripts/dkms-helper.sh`, shared with
  the other packages and `scripts/dkms-install.sh`. pacman runs hooks
  without a terminal, so they print the enrollment command instead of
  prompting.
- **`hypranticheat-server`** — the ban-pipeline report server, only needed
  on the machine that collects reports. See "Deployment" in the main README.

Split so each can be reinstalled or rebuilt independently — the
normal reason kernel-module AUR packages are structured this way.

## `source=` references a release tarball that doesn't exist yet

`PKGBUILD`'s `source=` points at the GitHub release archive for
`v${pkgver}` — an immutable tag-pinned tarball, not a mutable VCS ref, so
`sha256sums` is a real, checkable checksum rather than the `SKIP` a
`git+#tag=` source would force. This only resolves once that version is
actually tagged (see `RELEASING.md`); `sha256sums` is a placeholder until
then. To test mechanically before a real tag exists: build a local
tarball with the same layout GitHub's archive produces,
from the root of the repository —

```sh
git archive --format=tar --prefix=anticheat_x86-64-<pkgver>/ HEAD \
    | gzip > hypranticheat-<pkgver>.tar.gz
```

— and point `source=` at it with a `file://` URL (the tarball's absolute path).
Delete `packaging/aur/hypranticheat-<pkgver>.tar.gz` if an earlier build left
it there, as makepkg would use that one instead. It would also use one from
`SRCDEST`, so set that to an empty directory. Then, in `packaging/aur`:

```sh
export SRCDEST="$(mktemp -d)"
updpkgsums      # the local file's real checksum, as for a release tarball
makepkg -Cf     # -C removes the source tree an earlier build extracted,
                # -f replaces its packages
unset SRCDEST
```

Revert both `source=`/`sha256sums` before committing — do not commit anything
pointing anywhere other than the real upstream release tarball.

`scripts/check-aur-checksum.sh` keeps that placeholder from outliving
its reason to exist. It passes only while `v${pkgver}` is genuinely
untagged, fails the moment the tag (and therefore the tarball) exists
with `sha256sums` still `SKIP`, and — once a real digest is in place —
downloads the tarball and checks the digest actually matches it. It also
checks `.SRCINFO` agrees with `PKGBUILD`, because AUR enforces the digest
in `.SRCINFO`: an `updpkgsums` run that never went through
`makepkg --printsrcinfo` leaves the published package exactly as
unprotected as the placeholder did. `ci.yml` runs it on every push, so
nobody has to remember it at release time (keanehatescoding/anticheat-arm64#46).

## Testing

`scripts/packaging-smoke.sh arch` builds, lints, installs, exercises and
removes these packages in a throwaway container (the command is at the top
of the script). `.github/workflows/packaging.yml` runs it on every pull
request. DKMS really builds and signs the module there, against Arch's
`linux-headers`.

Not covered, because a container can't: loading the module, enrolling a
key in real Secure Boot firmware (a stand-in `mokutil` checks when it is
called), and running the report server under systemd.
