import tempfile
import unittest
from pathlib import Path

from PIL import Image

from modules.advanced_image import analyze_ela, difference_hash


class AdvancedImageTests(unittest.TestCase):
    def setUp(self):
        self.tempdir = tempfile.TemporaryDirectory()
        self.path = Path(self.tempdir.name) / "sample.jpg"
        Image.new("RGB", (32, 24), (120, 80, 40)).save(self.path, quality=95)

    def tearDown(self):
        self.tempdir.cleanup()

    def test_difference_hash_is_64_bit_hex(self):
        result = difference_hash(self.path)
        self.assertTrue(result["available"])
        self.assertEqual(len(result["value"]), 16)

    def test_ela_returns_descriptive_metrics(self):
        result = analyze_ela(self.path)
        self.assertTrue(result["available"])
        self.assertEqual(result["pixel_count"], 32 * 24)
        self.assertEqual(len(result["mean_absolute_difference_rgb"]), 3)
        self.assertIn("not", result["interpretation"].lower())

    def test_ela_skips_non_jpeg(self):
        png = self.path.with_suffix(".png")
        Image.new("RGB", (5, 5)).save(png)
        result = analyze_ela(png)
        self.assertFalse(result["available"])


if __name__ == "__main__":
    unittest.main()
