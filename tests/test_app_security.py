import io
import unittest
from pathlib import Path
from unittest.mock import patch

import app as dashboard


class DashboardSecurityTests(unittest.TestCase):
    def setUp(self):
        dashboard.app.config.update(TESTING=True)
        self.client = dashboard.app.test_client()

    def test_dashboard_sets_security_headers_and_csrf_token(self):
        response = self.client.get("/")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b' name="csrf_token"', response.data)
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["Cache-Control"], "no-store")

    def test_upload_without_csrf_is_rejected(self):
        response = self.client.post(
            "/analyze",
            data={"evidence_file": (io.BytesIO(b"not-an-image"), "sample.jpg")},
            content_type="multipart/form-data",
        )
        self.assertEqual(response.status_code, 400)

    def test_upload_uses_pipeline_and_removes_temp_copy(self):
        self.client.get("/")
        with self.client.session_transaction() as state:
            token = state["csrf_token"]
        before = set(Path(dashboard.UPLOAD_DIR).glob("*"))
        with patch.object(dashboard, "analyze_file", return_value=("<html>report</html>", {})) as analyze:
            response = self.client.post(
                "/analyze",
                data={
                    "csrf_token": token,
                    "case_id": "CASE-TEST",
                    "examiner": "Unit Test",
                    "evidence_file": (io.BytesIO(b"image-bytes"), "../../sample.jpg"),
                },
                content_type="multipart/form-data",
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, b"<html>report</html>")
        self.assertTrue(analyze.called)
        after = set(Path(dashboard.UPLOAD_DIR).glob("*"))
        self.assertEqual(before, after)


if __name__ == "__main__":
    unittest.main()
