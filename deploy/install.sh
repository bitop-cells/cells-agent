#!/usr/bin/env bash
# First install only. Never replace a running service or an existing operator binary.
set -euo pipefail
umask 077
[[ $(id -un) == nick && $HOME == /home/nick && $(uname -m) == x86_64 ]]
bin="$HOME/.local/bin/cells-agent"
unit=bitop-cells-agent.service
dest="/etc/systemd/system/$unit"
base="$HOME/.local/share/bitop-cells/managed-v1"
here=$(cd "$(dirname "$0")" && pwd)
[[ -x $1 && ! -e $bin && ! -L $bin && ! -e $dest && ! -L $dest ]]
[[ $(systemctl show "$unit" -p LoadState --value) == not-found ]]
[[ $(stat -c '%U:%a' "$base") == nick:700 ]]
(cd "$base/assets" && sha256sum -c SHA256SUMS)
mkdir -p "$HOME/.local/bin"
install -m 700 "$1" "$bin"
sudo -n systemd-analyze verify "$here/$unit"
sudo -n install -o root -g root -m 0644 "$here/$unit" "$dest"
sudo -n systemctl daemon-reload
sudo -n systemctl enable --now "$unit"
for i in {1..60}; do
    if printf '["inspect"]' | "$bin" call 2>/dev/null; then exit 0; fi
    sleep 0.1
done
exit 1
