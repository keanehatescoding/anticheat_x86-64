#!/bin/sh
# gen-unit.sh -- print the ac_server.service that the hypranticheat-server
# packages install, derived from server/ac_server.service so the sandboxing
# is maintained in one place. Run from the source tree's root.
#
# Differences from the original, which is written for a manual install:
#   - the script is under /usr/lib/hypranticheat-server, not /opt
#   - state is in its own directory, created by systemd. The daemon and DKMS
#     packages keep root-only data (baselines, the module signing key) in
#     /var/lib/anticheat, which must not belong to the server's user.
#   - the manual-install comment block is dropped
set -eu

in=server/ac_server.service
lib=/usr/lib/hypranticheat-server
state=hypranticheat-server

out="$(sed -e '1,/^\[Unit\]$/{/^\[Unit\]$/!d}' \
    -e "s|/opt/anticheat/server|$lib|g" \
    -e "s|/var/lib/anticheat|/var/lib/$state|g" \
    -e "s|^WorkingDirectory=|StateDirectory=$state\\nStateDirectoryMode=0700\\n&|" \
    "$in")"

# Fail the package build if the original changed so that an edit above no
# longer applies, instead of shipping a unit with the wrong paths.
for want in "[Unit]" "StateDirectory=$state" "ReadWritePaths=/var/lib/$state" \
            "EnvironmentFile=/etc/anticheat/ac_server.env"; do
    printf '%s\n' "$out" | grep -qxF "$want" || {
        echo "gen-unit.sh: '$want' missing from the generated unit" >&2; exit 1; }
done
printf '%s\n' "$out" | grep -qF "$lib/ac_server.py" || {
    echo "gen-unit.sh: ExecStart does not use $lib" >&2; exit 1; }
if printf '%s\n' "$out" | grep -qE '/opt/|/var/lib/anticheat'; then
    echo "gen-unit.sh: manual-install path left in the generated unit" >&2; exit 1
fi

cat <<HEADER
# hypranticheat ban-pipeline server. Set the keys in
# /etc/anticheat/ac_server.env, then: systemctl enable --now ac_server
# Change settings with \`systemctl edit ac_server\`, not in this file.

HEADER
printf '%s\n' "$out"
