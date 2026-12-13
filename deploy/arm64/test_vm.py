from vm import command

cell = b"c-" + b"f" * 32
start = cell + b" start 1 768 1073741824 120\n"
args = command(start)
assert "DeviceAllow=/dev/kvm rw" in args and "PrivateNetwork=yes" in args
assert "Slice=bitopcells.slice" in args and "CPUQuota=100%" in args
assert command(cell + b" stop\n") == [
    "/usr/bin/systemctl", "stop", "bitop-cell-" + cell.decode() + ".service"
]
for line in [
    start + b"extra", start.replace(cell, b"../bad"),
    start.replace(b"120", b"86401"), start.replace(b"768", b"6144"),
    start.replace(b" 1 ", b" 3 "), start.replace(b"1073741824", b"1073741825"),
    start.replace(b"120", b"120 -p User=root"), b"other.service stop\n",
]:
    try:
        command(line)
    except ValueError:
        continue
    raise AssertionError("invalid launcher input accepted")

assert "TemporaryFileSystem=/run:ro" in args
assert "/usr/bin/head -c 8388608 >serial.out" in args[-1]
assert "stat -c %d:%i ." in args[-1]

# Exercise the launch shell without KVM. The stub produces more bytes than
# the per-boot budget, and a changed directory must be rejected before I/O.
import subprocess
import tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as tmp:
    work = Path(tmp)
    identity = subprocess.check_output(
        ["/usr/bin/stat", "-c", "%d:%i", "."], cwd=work, text=True
    ).strip() if Path("/proc/self").exists() else None
    if identity:
        (work / "firecracker").write_text("#!/bin/sh\nhead -c 9437184 /dev/zero\n")
        (work / "firecracker").chmod(0o700)
        script = args[-1].replace("/opt/bitop-cells/arm64/firecracker", "./firecracker")
        sh = ["/bin/sh", "-ec", script, "vm"]
        assert subprocess.run(sh + ["0:0"], cwd=work).returncode != 0
        assert not (work / "serial.out").exists()
        subprocess.run(sh + [identity], cwd=work, check=True, timeout=5)
        assert (work / "serial.out").stat().st_size == 8388608

# The default worker retains RC8 limits. Only the aggregate slice can grow.
units = Path(__file__).parent
base = (units / "bitopcells.slice").read_text().splitlines()
assert {"CPUQuota=200%", "MemoryMax=6G", "MemorySwapMax=0"} <= set(base)
assert [l for l in (units / "spark.conf").read_text().splitlines()
        if l and not l.startswith("#")] == ["[Slice]", "CPUQuota=800%", "MemoryMax=24G"]
agent = (units / "bitop-cells-agent.service").read_text().splitlines()
for dependency in ("After=", "Requires="):
    assert any(line.startswith(dependency) and "bitopcells.slice" in line.split("=", 1)[1].split()
               for line in agent)
assert "MemoryMax=768M" in args
assert "OOMScoreAdjust=500" in args
