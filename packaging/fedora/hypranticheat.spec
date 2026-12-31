Name:           hypranticheat
Version:        1.0.0
Release:        1%{?dist}
Summary:        Daemon and CLI for a kernel-mode anticheat

License:        MIT OR GPL-2.0-only
URL:            https://github.com/keanehatescoding/anticheat_x86-64
# Same immutable, tag-pinned release tarball the AUR PKGBUILD uses (see
# packaging/aur/PKGBUILD). GitHub names the directory inside it after the
# *repository* (anticheat_x86-64-%{version}/), not after this package
# (hypranticheat) and not after the tarball's own filename -- verified
# against a real archive; %%autosetup's -n below has to match that.
Source0:        %{url}/archive/refs/tags/v%{version}.tar.gz

BuildRequires:  gcc
BuildRequires:  make
BuildRequires:  systemd-rpm-macros
Requires:       glibc

# Only x86-64 is supported: the kernel module hooks __x64_sys_*/
# __ia32_sys_* kprobe symbols specifically -- see README.md's "Build"
# section. ExclusiveArch (rather than just documenting it) makes an
# accidental %{?dist}-wide rebuild fail loudly instead of shipping a
# package that can never actually load its module.
ExclusiveArch:  x86_64

%description
A Linux kernel-mode anticheat: a loadable kernel module (LKM) performing
kernel-level integrity checks and process protection, plus this userspace
daemon/CLI that talks to it over a small ioctl interface
(/dev/anticheat) -- protect/scan/baseline/monitor commands, see
`anticheat --help`.

This package installs the daemon and CLI (anticheat) only. Real
kernel-level detection needs the companion hypranticheat-dkms package;
without it the daemon can only run against its userspace mock.

%package dkms
Summary:        Kernel module (DKMS) for a kernel-mode anticheat
# mok_signing_key/mok_certificate/framework.conf.d support (what %%post's
# /etc/dkms/framework.conf.d/anticheat.conf fragment relies on) only
# exists from DKMS 3.0 -- an older dkms would silently ignore that
# fragment and build unsigned.
Requires:       dkms >= 3.0
Requires:       %{name} = %{version}-%{release}
Provides:       anticheat-dkms
ExclusiveArch:  x86_64

%description dkms
Kernel module source for hypranticheat (syscall/module integrity, ptrace
denial, RWX/anon-exec detection), registered with DKMS so it is rebuilt
automatically on every kernel package upgrade. Building it needs Linux
kernel headers for the running kernel.

On install this package also points DKMS's built-in Secure Boot signing
at a self-generated Machine Owner Key (MOK) under /var/lib/anticheat/mok/.
Fedora packaging guidelines don't allow an interactive scriptlet, so unlike
upstream's scripts/dkms-install.sh, this package does
NOT run the MOK enrollment prompt for you -- if Secure Boot is on, enroll
it yourself once after installing with "sudo mokutil --import
/var/lib/anticheat/mok/mok.der", then reboot and approve it in the blue
"MOK Management" screen (Enroll MOK -> Continue -> enter the one-time
password -> Reboot). Until you do this, the signed module will fail to
load.

%package server
Summary:        Ban-pipeline report server for a kernel-mode anticheat
BuildArch:      noarch
Requires:       python3
%{?systemd_requires}

%description server
HTTP server that collects the reports hypranticheat daemons send and
answers ban lookups, backed by SQLite. It is only needed on the machine
that collects reports, not on the machines being protected.

The service (ac_server) is installed disabled: set its keys in
/etc/anticheat/ac_server.env first. It has no TLS of its own and listens
on localhost, so put a reverse proxy in front of it.

%prep
%autosetup -n anticheat_x86-64-%{version}

%build
# The daemon only -- the kernel module isn't buildable at package-build
# time (it needs the *installing* machine's own running kernel's
# headers, not the builder's); DKMS handles that at install time via the
# dkms subpackage below, same division as the AUR PKGBUILD.
%make_build CFLAGS="%{optflags}" daemon

%install
install -Dm711 anticheat %{buildroot}%{_bindir}/anticheat
install -dm755 %{buildroot}%{_localstatedir}/lib/anticheat/baselines

_dkmsdir=%{buildroot}%{_usrsrc}/anticheat-%{version}
install -Dm644 Makefile "${_dkmsdir}/Makefile"
install -Dm644 dkms.conf "${_dkmsdir}/dkms.conf"
cp -a src "${_dkmsdir}/"

install -Dm644 /dev/stdin \
    %{buildroot}%{_sysconfdir}/dkms/framework.conf.d/anticheat.conf <<-EOF
	mok_signing_key="/var/lib/anticheat/mok/mok.priv"
	mok_certificate="/var/lib/anticheat/mok/mok.der"
	EOF
# DKMS's own signing step creates the MOK key pair here on first build;
# pre-create the (empty, private) directory so that has somewhere to
# write regardless of install order.
install -dm700 %{buildroot}%{_localstatedir}/lib/anticheat/mok
install -Dm755 scripts/dkms-helper.sh %{buildroot}%{_prefix}/lib/hypranticheat/dkms-helper.sh

install -Dm755 server/ac_server.py %{buildroot}%{_prefix}/lib/hypranticheat-server/ac_server.py
install -dm755 %{buildroot}%{_unitdir}
sh packaging/server/gen-unit.sh > %{buildroot}%{_unitdir}/ac_server.service
install -Dm644 packaging/server/sysusers.conf %{buildroot}%{_sysusersdir}/hypranticheat-server.conf
install -dm750 %{buildroot}%{_sysconfdir}/anticheat
install -m600 packaging/server/ac_server.env %{buildroot}%{_sysconfdir}/anticheat/ac_server.env

%files
%license LICENSE-MIT LICENSE-GPL
%doc README.md THREAT_MODEL.md TROUBLESHOOTING.md
# Execute-only for other users: see the install target in the Makefile.
%attr(0711,root,root) %{_bindir}/anticheat
%dir %attr(0755,root,root) %{_localstatedir}/lib/anticheat
%dir %{_localstatedir}/lib/anticheat/baselines

%files dkms
%license LICENSE-MIT LICENSE-GPL
%dir %{_usrsrc}/anticheat-%{version}
%{_usrsrc}/anticheat-%{version}/Makefile
%{_usrsrc}/anticheat-%{version}/dkms.conf
%{_usrsrc}/anticheat-%{version}/src
%config(noreplace) %{_sysconfdir}/dkms/framework.conf.d/anticheat.conf
%dir %attr(0700,root,root) %{_localstatedir}/lib/anticheat/mok
%{_prefix}/lib/hypranticheat

%files server
%license LICENSE-MIT LICENSE-GPL
%doc README.md
%{_prefix}/lib/hypranticheat-server
%{_unitdir}/ac_server.service
%{_sysusersdir}/hypranticheat-server.conf
%dir %attr(0750,root,root) %{_sysconfdir}/anticheat
# Holds the bearer keys; systemd reads it as root.
%config(noreplace) %attr(0600,root,root) %{_sysconfdir}/anticheat/ac_server.env

%post server
%systemd_post ac_server.service

%preun server
%systemd_preun ac_server.service

%postun server
%systemd_postun_with_restart ac_server.service

%post dkms
# Remove any previously-registered anticheat DKMS version other than this
# one, so an upgrade doesn't leave a stale build registered alongside the
# new one -- same reasoning as the AUR package's post_upgrade hook, but
# done by asking dkms directly rather than diffing old/new version
# strings, since rpm %%post's "$1 == 2 means upgrade" doesn't tell us
# what the *previous* version actually was.
#
# dkms status prints "<module>/<version>, <kernel>, <arch>: <status>" per
# built kernel (or just "<module>/<version>: added" before any kernel
# build exists) -- the module *version* is inside field 1, not field 2
# (that's the kernel version); field 1 can also carry a trailing
# ": <status>" when there's no kernel/arch part, hence the extra `cut -d:`.
# sort -u collapses the one-line-per-built-kernel duplication down to
# distinct versions.
for old in $(dkms status -m anticheat 2>/dev/null | cut -d, -f1 | cut -d: -f1 | cut -d/ -f2 | tr -d ' ' | sort -u); do
    [ "$old" = "%{version}" ] && continue
    dkms remove -m anticheat -v "$old" --all >/dev/null 2>&1 || true
done

# --force: without it, `dkms install` for a version DKMS already has
# registered as installed (a Release-only reinstall/upgrade that didn't
# change Version, so %{version} is unchanged and the stale-version cleanup
# loop above deliberately left it alone) can fail instead of rebuilding
# against the just-updated /usr/src/anticheat-%{version} source -- same
# reasoning as the AUR package's post_upgrade hook, which passes --force
# here for exactly this case.
dkms add -m anticheat -v %{version} >/dev/null 2>&1 || true
%{_prefix}/lib/hypranticheat/dkms-helper.sh install %{version} --force
rc=$?
# Fedora packaging guidelines require scriptlets to never be interactive.
%{_prefix}/lib/hypranticheat/dkms-helper.sh enroll-mok --no-prompt

exit "$rc"

%preun dkms
# $1 == 0 is a real, final removal; $1 == 1 is "being removed as part of
# an upgrade" (the new package's own %%post above already re-added and
# rebuilt for the new version) -- only tear the module down in the
# former case, matching the AUR package's pre_remove hook.
if [ "$1" = "0" ]; then
    dkms remove -m anticheat -v %{version} --all >/dev/null 2>&1 || true
fi
exit 0

%changelog
* Wed Aug 26 2026 keanehatescoding <noreply@users.noreply.github.com> - 1.0.0-1
- Initial Fedora packaging: hypranticheat (daemon/CLI) and
  hypranticheat-dkms (kernel module via DKMS + Secure Boot MOK signing,
  same setup as scripts/dkms-install.sh and the AUR package).
- Add hypranticheat-server, the ban-pipeline report server.
