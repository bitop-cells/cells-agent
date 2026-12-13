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
