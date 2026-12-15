# cells-agent

For a new Linux worker, follow [Register a worker](https://docs.cells.bitop.dev/docs/operators/hosts).
The templates in `deploy/self-host/` use the selected operator's home under
`/home`. The outbound link requires a gateway IP allowlist. Leave the
older fleet-specific installer and service files out of a new deployment.

Rust supervisor for Linux x86-64 and ARM64 KVM. See [ARM64 setup](deploy/arm64/README.md) for the dedicated offline worker. The following instructions cover the original x86-64 installation. The service owns a
private Unix socket, not a network listener. The outbound connector uses it
directly; only the legacy remote CLI invokes `cells-agent call` over SSH. Do not expose this to untrusted
users: the operator must already have noninteractive sudo for systemd and
network namespace operations. No new sudoers rules or permanent KVM groups.

## Outbound controller connection

The additional `cells-link` binary uses the local socket and makes an
outbound [hybrid TLS connection](https://github.com/bitop-cells/cells-docs/blob/main/CONTROL-PLANE.md).
It needs a separate on-host key and issued certificates in
`~/.config/bitop-cells/link`. The example unit in deploy/ assumes the existing
private Tailscale network. Stopping the link does not stop local supervision.
Install the connector at /usr/local/libexec/cells-link only after verifying
the controller identity. Never distribute the CA signing key.
For other private routes see [host enrollment](https://github.com/bitop-cells/cells-docs/blob/main/ENROLLMENT.md).
Use deploy/enroll.sh only for a new host. Restrict its outbound IP allowlist
to the actual gateway; changing the endpoint file is not a firewall change.

### Resource measurements in the disposable stack

Only the [activity test](https://github.com/bitop-cells/cells-web#verify-cell-activity)
uses the optional `insights` feature. Build both the supervisor and link
with it for that test. The link advertises `bounded-v1` on its authenticated
connection. A controller that sees an older link skips these measurements.

An activity read asks for one exact Cell and generation. It gets a fresh
local socket with a 1.2-second deadline. A late reply cannot be mistaken
for the result of a subsequent stop. The link never repeats the request.
This leaves ordinary operator `stats` calls and the standard installation
unchanged.

## Application snapshots in the isolated lab

The optional `previews` feature selects the matching managed supervisor
in cells-runtime. The Linux guest helper needs the same feature. The
standard installation leaves both off. The connector uses its existing
authenticated link and never starts an HTTP listener or browser.

## Browser access in the isolated lab

The optional `member` feature enables the matching managed dispatch in
cells-runtime. The guest helper needs the same feature. The connector
continues to carry fixed requests over the existing authenticated link.
The [lab](https://github.com/bitop-cells/cells-web#verify-browser-access)
uses an offline Ubuntu guest and disposable identities. There is no
listener for browser connections on the worker. Keep the feature off on
installed workers.

## Two-worker project connections

An approved split grant uses the existing link identity and gateway address.
The connector checks the local worker alias in `project.enabled`, the grant
expiry and the supervisor acknowledgement before it opens a data channel.
It supports at most three concurrent bridges per worker. The controller
terminates TLS on both legs and can read the application traffic.
Disconnecting either control session ends the streams. A reconnect requires
a fresh grant. Before reverting the connector, withdraw grants, delete
project Cells and remove the worker opt-in marker.

## Dedicated three-CPU worker

For a disposable AMD64 application lab, a separate build can host
three nano Cells on one worker. The default worker still has a two-vCPU
pool. Use a fresh, dedicated Ubuntu 24.04 worker with cgroup v2 and
CPUs 0–2 online. Keep the normal disk and host memory reserves.
All managed VMs share this pool. The sample needs three free runner
slots and separate [project approval](https://docs.cells.bitop.dev/docs/operators/deployment#upgrade-a-private-project-worker).
The build does not change either permission.

Follow [Register a worker](https://docs.cells.bitop.dev/docs/operators/hosts)
on an empty host. In the agent build step use
`cargo build --release --locked --bins --features three-cpu` from
`cells-agent`. Before enabling the supervisor for the first time,
install the supplied slice and dependency from that directory.

```bash
set -euo pipefail
unit="bitop-cells-agent@$(id -un).service"
units=/etc/systemd/system
test ! -e "$units/cellsproject.slice"
test ! -e "$units/$unit.d/three-cpu.conf"
sudo install -m 0644 deploy/self-host/cellsproject.slice "$units/"
sudo install -d -m 0755 "$units/$unit.d"
sudo install -m 0644 deploy/self-host/three-cpu.conf "$units/$unit.d/"
sudo systemctl daemon-reload
sudo systemd-analyze verify cellsproject.slice "$unit"
```

Start the supervisor as in the worker guide. Before enrolling the
link, check `systemctl is-active cellsproject.slice` and run
`printf '["inspect"]' | /usr/local/libexec/cells-agent call`. Require
`pool.vcpu` and `available.vcpu` of 3, `accepting` true and the expected
project host after approval. Limits are checked on inspection, admission
and again before the transient VM unit starts. A missing or changed
slice blocks admission. A refusal during boot can leave a stopped disk
and an advanced generation. Inspect the original allocation and use its
current reference for cleanup. The supervisor can still reconcile expiry.
The [runtime guide](https://github.com/bitop-cells/cells-runtime#dedicated-amd64-pool-in-a-disposable-lab)
lists the exact limits.

Keep this setting stable. To revert, drain the worker, withdraw any
grants, verify deletion and stop both services. Restore the standard
supervisor, remove only this lab's drop-in and empty slice, reload
systemd and verify the normal pool before admitting new work. The
offline checks cover the templates, kernel limits and admission logic.
Three simultaneous KVM boots still need validation on suitable hardware.

## First install on a dedicated pilot host

Review the Ubuntu-specific paths in the unit and installer (currently for
`nick`). Clone cells-core, cells-runtime, cells-agent, cells-controller and
cells-cli as siblings. Follow the runtime's pilot prerequisites. From the
parent directory, run the following as the operator, skipping the first
step if that host already has v1 pilot assets:

```sh
bash cells-runtime/pilot/prepare.sh
(cd cells-runtime && RUSTFLAGS="-C target-feature=+crt-static" cargo build --locked --release --target x86_64-unknown-linux-gnu --bin cells-guest)
CELLS_GUEST="$PWD/cells-runtime/target/x86_64-unknown-linux-gnu/release/cells-guest" bash cells-runtime/managed/prepare.sh
(cd cells-cli && cargo build --release --locked)
(cd cells-agent && cargo build --release --locked)
mkdir -p ~/.local/bin
install -m 700 cells-cli/target/release/cells-ctl ~/.local/bin/cells-ctl
bash cells-agent/deploy/install.sh cells-agent/target/release/cells-agent
systemctl status bitop-cells-agent
printf '["inspect"]' | ~/.local/bin/cells-agent call
```

The installer refuses an existing agent or unit. The service starts at boot
and reconciles persistent manifests every two seconds when idle, and before
requests. One operation runs at a time per host; a long command may delay
collection. Each VM has its own transient systemd service bounded by the
remaining lease. A supervisor restart does not restart the guest. A host
reboot leaves unexpired disks stopped; expiry also applies to stopped disks.

Drain before maintenance, verify that all owned Cells have been deleted or
expired, and account for retained snapshots before uninstalling. Do not
remove the supervisor while active leases need cleanup. For incomplete
cleanup check `journalctl -u bitop-cells-agent`, the systemd unit and the
corresponding directory under `~/.local/share/bitop-cells/managed-v1`. Never
remove records to override a failed teardown. No arbitrary orphan discovery
or production authorization is implemented.

The full check uses Python with cryptography 50.0.1 for disposable ARM release signatures.
