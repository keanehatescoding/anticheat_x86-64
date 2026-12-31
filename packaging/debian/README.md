# Debian packaging

This directory *is* a `debian/` control directory's contents, kept under
`packaging/debian/` instead of at the repo root so the root doesn't carry
Debian-specific files unconditionally. `dpkg-buildpackage` requires
`debian/` at the top of the source tree it's building, so stage it there
first:

```sh
cp -a packaging/debian debian
dpkg-buildpackage -us -uc -b
```

(`-us -uc`: don't try to GPG-sign the source/changes files, which needs a
key most build machines won't have configured. Drop them to sign a real
release build.) This produces `../hypranticheat_<ver>_amd64.deb`,
`../hypranticheat-dkms_<ver>_amd64.deb` and
`../hypranticheat-server_<ver>_all.deb` (`.deb`s land in the parent
directory by convention, not `debian/`). Remove the staged `debian/`
directory afterwards (`rm -rf debian`) so it doesn't get committed by
accident.

## Split package

Same split as the AUR package (`packaging/aur/`) and for the same reason
— each can be reinstalled or rebuilt independently:

- **`hypranticheat`** — the userspace daemon/CLI (`anticheat`), docs, and
  the `/var/lib/anticheat/baselines` state directory.
- **`hypranticheat-dkms`** — the kernel module source, registered with
  DKMS from `hypranticheat-dkms.postinst`/`.prerm`. The build and Secure
  Boot enrollment steps are in `scripts/dkms-helper.sh`, shared with the
  other packages and `scripts/dkms-install.sh`. `control` pins `dkms (>= 3.0)` because
  `mok_signing_key`/`mok_certificate`/`framework.conf.d` support — what
  the postinst's `/etc/dkms/framework.conf.d/anticheat.conf` fragment
  relies on — was only added in DKMS 3.0; an older `dkms` would silently
  ignore that fragment and build unsigned.
- **`hypranticheat-server`** — the ban-pipeline report server, only needed
  on the machine that collects reports. See "Deployment" in the main README.

## Native package, not an archive upload

`debian/source/format` is `3.0 (native)` — there's no separate upstream
tarball, this builds straight from a checkout (or the same GitHub release
tarball the other packaging flavors use, extracted). This is *not*
intended for upload to the actual Debian archive (that has its own much
stricter review process, à la AUR vs. an official Arch repo) — it exists
so `dpkg-buildpackage`/`debuild` produce a working, installable `.deb` for
anyone building locally or hosting their own APT repo, the Debian
equivalent of what `packaging/aur/PKGBUILD` gives Arch users.

## Testing

`scripts/packaging-smoke.sh debian` builds, lints, installs, exercises and
removes these packages in a throwaway container (the command is at the top
of the script). `.github/workflows/packaging.yml` runs it on every pull
request. DKMS really builds and signs the module there, against the
distribution's kernel headers.

Not covered, because a container can't: loading the module, enrolling a
key in real Secure Boot firmware (a stand-in `mokutil` checks when it is
called), and running the report server under systemd.

## Supported releases

Debian 13 or later, and the Ubuntu LTS releases that have a new enough
kernel (the module needs 6.12 or later):

- **Ubuntu 26.04**: works with its default kernel.
- **Ubuntu 24.04**: needs the HWE kernel and headers
  (`linux-generic-hwe-24.04`); its original kernel is 6.8. While
  `hypranticheat-dkms` is installed, 24.04's DKMS (3.0.11) treats a too-old
  kernel as an error, so installing headers for 6.8 fails.
- **Ubuntu 22.04**: not supported. Its newest kernel is 6.8 and its DKMS is
  older than 3.0.
