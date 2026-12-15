"""Check vendored sources and exercise the same C translation unit built by both apps."""
import ctypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
CORE = ROOT / "native/xwing"
VENDOR = CORE / "mlkem_native"
VECTORS = ROOT / "fixtures/xwing"


class PortableXWing(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        library = Path(temp.name) / "xwing.so"
        subprocess.run([
            os.environ.get("CC", "cc"), "-shared", "-fPIC", "-std=c99", "-O2",
            "-I", str(VENDOR), str(CORE / "bsig_xwing.c"), "-o", str(library)
        ], check=True)
        cls.core = ctypes.CDLL(str(library))
        cls.core.bsig_xwing_public_key.argtypes = [ctypes.c_void_p] * 2
        cls.core.bsig_xwing_decapsulate.argtypes = [ctypes.c_void_p] * 4

    def test_integrity(self):
        manifest = VENDOR / "MANIFEST.sha256"
        expected = {}
        for line in manifest.read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            expected[name] = digest
        actual = {
            str(f.relative_to(VENDOR)): hashlib.sha256(f.read_bytes()).hexdigest()
            for f in VENDOR.rglob("*") if f.is_file() and f != manifest
        }
        self.assertEqual(expected, actual)

    def test_self_test(self):
        self.assertEqual(self.core.bsig_xwing_self_test(), 0)

    def test_senders(self):
        for sender in ["apple", "bouncy_castle", "go"]:
            vectors = json.loads((VECTORS / f"{sender}_vectors.json").read_text())
            self.assertEqual(vectors["suite"], {"kem": 0x647a, "kdf": 1, "aead": 2})
            self.assertEqual(len(vectors["cases"]), 4)
            for i, case in enumerate(vectors["cases"]):
                with self.subTest(sender=sender, index=i):
                    self.check_case(case)

    def check_case(self, case):
        seed = bytes.fromhex(case["seed"])
        pk = bytes.fromhex(case["publicKey"])
        enc = bytes.fromhex(case["payload"])[:1120]
        self.assertEqual((len(seed), len(pk), len(enc)), (32, 1216, 1120))
        public = ctypes.create_string_buffer(1216)
        secret = ctypes.create_string_buffer(32)
        self.assertEqual(self.core.bsig_xwing_public_key(seed, public), 0)
        self.assertEqual(public.raw, pk)
        decap = self.core.bsig_xwing_decapsulate
        self.assertEqual(decap(seed, pk, enc, secret), 0)
        self.assertEqual(secret.raw.hex(), case["sharedSecret"])
        self.assertEqual(decap(seed, bytes(1216), enc, secret), -2)
        self.assertEqual(secret.raw, bytes(32))


if __name__ == "__main__":
    unittest.main()
