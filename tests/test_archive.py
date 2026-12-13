"""Check the archive without importing any archived code."""
import hashlib
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
BLOBS = {
    "blind_sqli.py": "1b16fbd851fdb81cec01f7687c381b437fcc303a",
    "ssrf_probe.py": "90a48ad600126a46a47ec9ab3a6249fe2d42ccfe",
    "traversal_sniper.py": "8a60f5c096d03aeaac5e1a89b0906cec1dfd704f",
    "jwt_forge.py": "45eeb3217c84956cd0dc27e51cb6671f79ac6e37",
    "credstuff.py": "bd4c0ece54a0e6779fe677146191125027b72197"
}


class ArchiveTests(unittest.TestCase):
    def test_original_blobs_outside_active_tools(self):
        for name, expected in BLOBS.items():
            with self.subTest(name=name):
                self.assertFalse((ROOT / "TOOLS" / name).exists())
                data = (ROOT / "backup" / "TOOLS" / name).read_bytes()
                header = f"blob {len(data)}\0".encode("ascii")
                self.assertEqual(hashlib.sha1(header + data).hexdigest(), expected)
