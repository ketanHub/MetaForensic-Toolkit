import tempfile
import unittest
from pathlib import Path

from PIL import Image

from modules.signatures import inspect_signature


class SignatureTests(unittest.TestCase):
    def test_jpeg_signature_matches_extension(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.jpg"
            Image.new("RGB", (16, 16), "white").save(path, format="JPEG")
            result = inspect_signature(str(path))
            self.assertEqual(result["detected_format"], "jpeg")
            self.assertTrue(result["extension_matches_signature"])

    def test_pdf_signature_detected(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.pdf"
            path.write_bytes(b"%PDF-1.7\nnot-a-complete-pdf")
            result = inspect_signature(str(path))
            self.assertEqual(result["detected_format"], "pdf")
            self.assertTrue(result["extension_matches_signature"])

    def test_disguised_extension_is_flagged(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "sample.jpg"
            path.write_bytes(b"%PDF-1.7\nnot-a-complete-pdf")
            result = inspect_signature(str(path))
            self.assertFalse(result["extension_matches_signature"])


if __name__ == "__main__":
    unittest.main()
