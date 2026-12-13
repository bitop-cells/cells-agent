# Dedicated ARM64 worker

Use a 4 KiB Linux ARM64 KVM host with systemd 259, a dedicated
`cells-worker` account with a locked password and nologin shell, no
supplementary groups and no sudo. Use a root-owned home at
`/home/cells-worker` and root-owned parents of the empty mount point
`.local/share/bitop-cells/managed-v1`. Provision a private writable
`.config` for enrollment. Do not install on an occupied store.

Prepare boot assets with the matching runtime, verify the release,
and place the reviewed units, scripts, agent, link and assets directory
in a root-owned mode 0700 staging directory. Run `bash install.sh` there
as root. The new loop filesystem reserves 48 GiB on /var/lib. The
installer starts the supervisor drained and leaves the link disabled.
The VM service accepts only fixed start and stop messages via a local
socket. Only the VMM receives KVM access. The slice bounds all VMs to
two CPUs, 6 GiB and zero swap. The storage limit covers logs too.

Before enrollment, test local resume, a disposable run with the final
arguments `--network none --arch arm64`, guest architecture, VSock
transfers, expiry, delete receipts and a final drain. Use the outbound
enrollment procedure as cells-worker. Add only the verified gateway
IP as an IPAddressAllow systemd drop-in for the link. Its default
policy denies all IP traffic. Verify the controller roster, peer pins
and site architecture together. Enable both agent and link after
staging the verified configuration. Resume only after the live
controller sees a drained, empty worker and the other hosts reconnect.

To retire, drain, confirm an empty store and reconciled ledger, and
disable the connector before removing the site and pin. Stop the
agent and socket before unmounting. Keep the store and receipts until
the operator has approved removal.

For an ARM worker release, run `python3 -B release.py STAGE MANIFEST --agent AGENT_SHA --runtime RUNTIME_SHA --core CORE_SHA --verify-with PUBLIC_KEYS` with independently pinned keys and full Git revisions. STAGE contains the three ARM binaries, installed unit sources, launcher, installer, `boot.sha256` and (from RC9) `spark.conf`. Check the latter with `sha256sum -c` in the installed boot directory. Never substitute an x86 worker bundle. The controller has a separate release manifest.

The supervisor reserves disk extents before publishing each Cell or
snapshot. Admission retains at least 1 GiB for logs and metadata on top
of the filesystem overhead. Each boot pipes the serial stream through
an 8 MiB cap. Exhausting that cap can interrupt a guest and requires
cleanup. The connector sees the dedicated agent socket directory and
its own identity. Its private /run and the VM's private /run hide the
launcher socket even when that socket is recreated.

### Optional Spark allocation

The agent requires the active VMM slice at startup. The runtime reads its
cgroup v2 CPU, memory and swap limits on every inspection and admission.
The installer retains the default limits. On the approved bitop-spark host
only, the separately installed, signed `spark.conf` raises aggregate limits
to 8 vCPU and 24 GiB. Individual VM ceilings, disk reservation and network
restrictions stay unchanged. Unknown combinations block inspection and
admission. Drain, delete and expiry still work.

Before upgrading an enrolled worker, verify the complete bundle including
the drop-in. Drain just this host and reconcile all assignments, disks and
VM units. Stop the connector, agent and empty slice. Install the matching
binaries, service and root-owned `/etc/systemd/system/bitopcells.slice.d/spark.conf`.
Keep the base slice, gateway allowlist and boot assets. Reload systemd and
start the agent. Check the live limits, installed hashes, empty inventory
and drain before reconnecting. Check the controller view before resuming.
For rollback repeat the drain and empty checks, stop the same three units,
remove only the Spark override and restore the prior signed binaries, launcher and
service together. Confirm 2 vCPU, 6 GiB and zero swap before resuming.

The larger profile reserves a 16 GiB host margin plus the full running
VM commitment against MemAvailable at each admission. This counts resident
memory conservatively. VMM units have OOMScoreAdjust=500 to favor reclaiming
Cells under pressure. Neither setting guarantees memory for other services.
Install the signed launcher alongside the agent and service. Verify the
effective drop-in path and read cpu.max, memory.max and memory.swap.max as
cells-worker before resuming. Expect a quota ratio of 8 (typically `800000 100000`), 25769803776
bytes and zero swap.
