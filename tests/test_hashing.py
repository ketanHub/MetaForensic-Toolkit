import os
import tempfile
import unittest
from pathlib import Path

from modules.hashing import acquisition_record, compute_hashes, verify_hashes


class HashingTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.path = Path(self.tempdir.name) / "evidence.bin"
        self.path.write_bytes(b"original forensic evidence\x00\x01")

    def tearDown(self):
        self.tempdir.cleanup()

    def test_hashes_include_strong_and_legacy_digests(self):
        hashes = compute_hashes(self.path)
        self.assertEqual(set(hashes), {"md5", "sha1", "sha256", "sha512"})
        self.assertEqual(len(hashes["sha256"]), 64)
        self.assertEqual(len(hashes["sha512"]), 128)

    def test_acquisition_record_and_integrity_verification(self):
        record = acquisition_record(self.path, original_filename="phone-image.jpg")
        self.assertEqual(record["filename"], "phone-image.jpg")
        self.assertTrue(record["acquisition_id"])
        self.assertEqual(record["hash_algorithms"]["primary"], ["sha256", "sha512"])
        result = verify_hashes(self.path, record["hashes"])
        self.assertTrue(result["matches"])

    def test_modified_file_fails_verification(self):
        record = acquisition_record(self.path)
        self.path.write_bytes(b"changed evidence")
        result = verify_hashes(self.path, record["hashes"])
        self.assertFalse(result["matches"])
        self.assertIn("sha256", result["mismatches"])

    @unittest.skipUnless(hasattr(os, "O_NOFOLLOW"), "O_NOFOLLOW is not available")
    def test_symlink_is_rejected(self):
        link = self.path.with_name("evidence-link.bin")
        link.symlink_to(self.path)
        with self.assertRaises((OSError, ValueError)):
            acquisition_record(link)

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            compute_hashes(self.path.with_name("missing.bin"))


if __name__ == "__main__":
    unittest.main()
