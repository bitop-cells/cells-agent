"""Detached ARM64 worker release, including local boot hashes and installed units."""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import stat
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

KEYS = {
    "ed25519": (ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey),
    "ml-dsa-65": (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey),
}
BINARIES = ("cells-agent", "cells-link", "cells-guest")
FILES = ("boot.sha256", "vm.py", "store.mount", "install.sh", "bitopcells.slice",
         "bitop-cells-agent.service", "bitop-cells-link.service",
         "bitop-cells-vm.socket", "bitop-cells-vm@.service")


def describe(stage, **commits):
    if not all(re.fullmatch("[0-9a-f]{40}", rev) for rev in commits.values()):
        raise ValueError("expected exact source revisions")
    hashes = {}
    # Existing RC8 bundles predate the optional slice drop-in.
    profile = ("spark.conf",) if os.path.lexists(stage / "spark.conf") else ()
    for name in BINARIES + FILES + profile:
        path = stage / name
        if not stat.S_ISREG(path.lstat().st_mode):
            raise ValueError("expected regular files")
        data = path.read_bytes()
        if name in BINARIES and (data[:7] != b"\x7fELF\x02\x01\x01" or data[18:20] != b"\xb7\0"):
            raise ValueError("expected ARM64 Linux ELF")
        if name == "boot.sha256":
            lines = data.decode("ascii").splitlines()
            if len(lines) != 4:
                raise ValueError("expected four boot checksums")
            for line, asset in zip(lines, ("firecracker","vmlinux","initrd.gz","ubuntu.gz")):
                if not re.fullmatch("[0-9a-f]{64}  " + re.escape(asset), line):
                    raise ValueError("invalid boot checksums")
        hashes[name] = hashlib.sha256(data).hexdigest()
    return dict(platform="linux/arm64", commits=commits, sha256=hashes)


def payload(manifest):
    return b"bitop-cells/arm-worker/v1\0" + json.dumps(
        manifest, sort_keys=True, separators=(",", ":")).encode("ascii")


def verify(public, manifest, release):
    if (set(release) != {"manifest","signatures"} or release["manifest"] != manifest
            or set(release["signatures"]) != set(KEYS)):
        raise ValueError("release or signature set mismatch")
    for name, (_, cls) in KEYS.items():
        key = serialization.load_der_public_key((public / (name+".pub")).read_bytes())
        if not isinstance(key, cls):
            raise ValueError("incorrect signing key type")
        key.verify(base64.b64decode(release["signatures"][name], validate=True), payload(manifest))


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("stage", type=Path)
    p.add_argument("release", type=Path)
    for name in ("core", "agent", "runtime"):
        p.add_argument("--"+name, required=True)
    group = p.add_mutually_exclusive_group(required=True)
    group.add_argument("--sign-with", type=Path)
    group.add_argument("--verify-with", type=Path)
    a = p.parse_args()
    m = describe(a.stage, core=a.core, agent=a.agent, runtime=a.runtime)
    if a.verify_with:
        verify(a.verify_with, m, json.loads(a.release.read_bytes()))
        return
    if "spark.conf" not in m["sha256"]:
        raise ValueError("missing signed Spark profile")
    signatures = {}
    for name, (cls, _) in KEYS.items():
        path = a.sign_with / (name+".key")
        mode = path.lstat().st_mode
        if not stat.S_ISREG(mode) or stat.S_IMODE(mode) != 0o600:
            raise ValueError("expected private signing key mode 0600")
        key = serialization.load_der_private_key(path.read_bytes(), password=None)
        if not isinstance(key, cls):
            raise ValueError("incorrect signing key type")
        signatures[name] = base64.b64encode(key.sign(payload(m))).decode("ascii")
    release = dict(manifest=m, signatures=signatures)
    verify(a.sign_with / "public", m, release)
    with a.release.open("x") as f:
        json.dump(release, f, sort_keys=True, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
