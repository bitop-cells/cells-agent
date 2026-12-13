#!/usr/bin/env bash
# First install only, from a root-owned staging directory with verified inputs.
set -euo pipefail
umask 077
cd "$(dirname "$0")"
[[ $EUID == 0 && $(uname -m) == aarch64 && -c /dev/kvm ]]
[[ $(stat -c %u:%a .) == 0:700 && $(id -Gn cells-worker) == cells-worker ]]
[[ $(getent passwd cells-worker | cut -d: -f6-7) == /home/cells-worker:/usr/sbin/nologin ]]
store=/home/cells-worker/.local/share/bitop-cells/managed-v1
[[ $(systemctl --version | awk 'NR == 1 { print $2 }') -ge 259 ]]
parent=$(dirname "$store")
while [[ $parent != / ]]; do
    [[ -d $parent && ! -L $parent && $(stat -c %u "$parent") == 0 ]]
    (( (8#$(stat -c %a "$parent") & 022) == 0 ))
    parent=$(dirname "$parent")
done
image=/var/lib/bitop-cells-store.ext4
assets=/opt/bitop-cells/arm64
tools=/usr/local/libexec/bitop-cells
units=/etc/systemd/system
mount=$(systemd-escape --path --suffix=mount "$store")
for path in "$assets" "$tools" "$image" "$units/$mount" "$units"/bitop-cells* "$units/bitopcells.slice" "$units/bitopcells.slice.d"; do
    [[ ! -e $path && ! -L $path ]]
done
[[ "$(realpath "$store")" == "$store" && -z "$(ls -A "$store")" ]]
[[ $(df --output=avail -B1 /var/lib | tail -1) -gt $((68*1024**3)) ]]
(cd assets; sha256sum -c SHA256SUMS)
install -d -m755 /opt/bitop-cells "$assets" "$tools"
install -m555 assets/firecracker "$assets/"
install -m444 assets/{vmlinux,initrd.gz,ubuntu.gz,SHA256SUMS} "$assets/"
install -m555 cells-agent cells-link vm.py "$tools/"
install -m644 *.service *.socket *.slice "$units/"
install -m644 store.mount "$units/$mount"
systemd-analyze verify "$units/$mount" "$units"/bitop-cells-{agent.service,vm.socket,vm@.service,link.service} "$units/bitopcells.slice"
fallocate -l 48G "$image"
mkfs.ext4 -q -E nodiscard -m0 -F "$image"
systemctl daemon-reload
systemctl start "$mount"
mountpoint -q "$store"
chown cells-worker:cells-worker "$store"
chmod 700 "$store"
install -d -o cells-worker -g cells-worker -m700 "$store/snapshots"
install -o cells-worker -g cells-worker -m600 /dev/null "$store/drain"
# Do not connect to the controller until after the isolated boot tests.
systemctl start bitop-cells-agent.service
