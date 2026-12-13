"""One systemd-activated request. Only fixed networkless managed VMs."""
import os
import re
import subprocess
import sys

STORE = "/home/cells-worker/.local/share/bitop-cells/managed-v1"
GIB = 1 << 30
RUN = "exec 3<>serial.in; exec /opt/bitop-cells/arm64/firecracker --no-api --level Error --config-file config.json <&3 >>serial.out 2>&1"


def command(line):
    match = re.fullmatch(
        rb"(c-[0-9a-f]{32}) (stop|start ([1-2]) ([0-9]{3,4}) ([0-9]{10,11}) ([0-9]{1,5}))\n",
        line,
    )
    if not match:
        raise ValueError("invalid VM request")
    name = match[1].decode("ascii")
    unit = f"bitop-cell-{name}.service"
    if match[2] == b"stop":
        return ["/usr/bin/systemctl", "stop", unit]
    cpu, memory, disk, ttl = map(int, match.groups()[2:])
    if not (
        768 <= memory <= 5376 and memory % 128 == 0
        and GIB <= disk <= 32 * GIB and disk % GIB == 0
        and 3 <= ttl <= 86400
    ):
        raise ValueError("invalid VM limits")
    work = f"{STORE}/{name}"
    args = ["/usr/bin/systemd-run", "--quiet", "--collect", "--service-type=exec",
            "--expand-environment=no", "--unit", unit]
    for prop in (
        "User=cells-worker", "SupplementaryGroups=kvm", "NoNewPrivileges=yes",
        "CapabilityBoundingSet=", "DevicePolicy=closed", "DeviceAllow=/dev/kvm rw",
        "PrivateNetwork=yes", "PrivatePIDs=yes", "PrivateTmp=yes", "ProtectSystem=strict", "ProtectHome=tmpfs",
        "RestrictAddressFamilies=AF_UNIX", "InaccessiblePaths=/run/bitop-cells-vm.sock",
        "Slice=bitopcells.slice", "ReadOnlyPaths=/opt/bitop-cells/arm64",
        f"BindPaths={work}", f"ReadWritePaths={work}", f"WorkingDirectory={work}",
        f"RuntimeMaxSec={ttl}", f"MemoryMax={memory}M", f"CPUQuota={cpu * 100}%",
        "TasksMax=32", "UMask=0077", f"LimitFSIZE={disk}", "TimeoutStopSec=5",
    ):
        args.extend(["-p", prop])
    return args + ["/bin/sh", "-ec", RUN]


if __name__ == "__main__":
    args = command(sys.stdin.buffer.readline(100))
    if args[0] == "/usr/bin/systemd-run":
        work = next(p.split("=", 1)[1] for p in args if p.startswith("WorkingDirectory="))
        if not os.path.ismount(STORE) or os.path.realpath(work, strict=True) != work:
            raise ValueError("unsafe store")
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)
    print("ok", flush=True)
