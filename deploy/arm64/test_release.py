"""Generate disposable signing keys and simulate RC8 and RC9 worker bundles."""
import base64
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization as ser
import release


class Bundle(unittest.TestCase):
    def test_profiles(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            pub = root / "public"
            pub.mkdir()
            keys = {}
            for name, (cls, _) in release.KEYS.items():
                key = keys[name] = cls.generate()
                private = root / (name + ".key")
                private.touch(mode=0o600)
                private.write_bytes(key.private_bytes(
                    ser.Encoding.DER, ser.PrivateFormat.PKCS8, ser.NoEncryption()))
                (pub / (name + ".pub")).write_bytes(key.public_key().public_bytes(
                    ser.Encoding.DER, ser.PublicFormat.SubjectPublicKeyInfo))
            stage = root / "stage"
            stage.mkdir()
            for name in release.BINARIES:
                (stage / name).write_bytes(b"\x7fELF\x02\x01\x01" + bytes(11) + b"\xb7\x00")
            for name in release.FILES:
                (stage / name).write_bytes(b"fixture")
            (stage / "boot.sha256").write_text("".join(
                "a"*64 + "  " + n + "\n" for n in ("firecracker","vmlinux","initrd.gz","ubuntu.gz")))
            rev = "f"*40
            old = release.describe(stage, core=rev, agent=rev, runtime=rev)
            legacy = root / "old.json"
            legacy.write_text(json.dumps(dict(manifest=old, signatures={
                name: base64.b64encode(key.sign(release.payload(old))).decode()
                for name, key in keys.items()})))
            new = root / "new.json"

            def run(path, sign=False):
                args = ["release", str(stage), str(path), "--agent", rev, "--runtime", rev,
                        "--core", rev, "--sign-with" if sign else "--verify-with",
                        str(root if sign else pub)]
                with patch.object(sys, "argv", args):
                    release.main()

            profile = stage / "spark.conf"
            run(legacy)
            with self.assertRaises(ValueError):
                run(new, True)
            profile.write_text("approved")
            with self.assertRaises(ValueError):
                run(legacy)
            run(new, True)
            run(new)
            profile.write_text("changed")
            with self.assertRaises(ValueError):
                run(new)
            profile.unlink()
            with self.assertRaises(ValueError):
                run(new)
            profile.symlink_to(stage / "vm.py")
            with self.assertRaises(ValueError):
                run(new)


if __name__ == "__main__":
    unittest.main()
