import unittest
from datetime import datetime, timezone

from modules.tamper_detect import (
    _delta_seconds,
    _parse_dt,
    check_exiftool_tampering,
    check_image_tampering,
    summarize,
)


class TamperDetectionTests(unittest.TestCase):
    def test_naive_and_aware_times_are_not_compared(self):
        naive = _parse_dt("2026:12:17 10:30:00")
        aware = _parse_dt("2026-12-17T10:30:00+00:00")
        self.assertIsNone(_delta_seconds(naive, aware))

    def test_exiftool_optional_groups_do_not_create_scrubbing_finding(self):
        metadata = {
            "available": True,
            "present_segments": ["File", "IFD0"],
            "grouped_metadata": {"File": {"FileType": "JPEG"}, "IFD0": {"Make": "Example"}},
        }
        findings = check_exiftool_tampering(metadata)
        self.assertFalse(any("scrubbing" in item["check"].lower() for item in findings))

    def test_exiftool_missing_does_not_crash(self):
        findings = check_exiftool_tampering({"available": False, "error": "not installed"})
        self.assertEqual(findings[0]["severity"], "info")

    def test_timezone_naive_image_metadata_does_not_crash_against_aware_fs_time(self):
        image = {
            "exif_present": True,
            "datetime_original": "2026:12:17 10:00:00",
            "datetime_modified": "2026:12:17 10:10:00",
            "gps": None,
        }
        fs = {"fs_modified": datetime.now(timezone.utc).isoformat()}
        findings = check_image_tampering(image, fs)
        self.assertFalse(any("timestamp drift" in item["check"].lower() for item in findings))

    def test_summary_is_stable_for_empty_findings(self):
        severity, summary = summarize([])
        self.assertEqual(severity, "info")
        self.assertIn("No metadata anomalies", summary)


if __name__ == "__main__":
    unittest.main()
