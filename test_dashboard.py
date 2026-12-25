import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import dashboard
from authlog_detect import save_events


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)

        database_path = Path(self.directory.name) / "dashboard.sqlite"

        event = {
            "event_id": 2,
            "timestamp": "2026-11-01T10:00:00+00:00",
            "username": "alice",
            "source_ip": "192.0.2.10",
            "result": "failure",
        }
        alert = {
            "rule": "repeated_failures",
            "source_ip": "192.0.2.10",
            "start_time": event["timestamp"],
            "end_time": event["timestamp"],
            "failure_count": 1,
            "evidence": [event],
        }

        save_events(database_path, [event], [alert], 1, 5)

        database_patch = patch.object(
            dashboard, "DATABASE_PATH", database_path
        )
        database_patch.start()
        self.addCleanup(database_patch.stop)

        self.client = dashboard.app.test_client()

        self.alert_id = dashboard.query_database(
            "SELECT alert_id FROM alerts"
        )[0]["alert_id"]

    def test_index_displays_saved_alert(self):
        response = self.client.get("/")

        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn("1 alerts match your filters.", page)
        self.assertIn(f"/alerts/{self.alert_id}", page)

    def test_matching_filters_display_alert(self):
        response = self.client.get(
            "/",
            query_string={
                "rule": "repeated_failures",
                "ip": "192.0.2.10",
            },
        )

        self.assertEqual(response.status_code, 200)
        self.assertIn(
            "1 alerts match your filters.",
            response.get_data(as_text=True),
        )

    def test_nonmatching_filters_hide_alert(self):
        cases = [
            {"rule": "password_spraying"},
            {"ip": "192.0.2.99"},
            {"ip": "' OR 1=1 --"},
        ]

        for filters in cases:
            with self.subTest(filters=filters):
                response = self.client.get("/", query_string=filters)

                self.assertEqual(response.status_code, 200)
                page = response.get_data(as_text=True)
                self.assertIn("No matching alerts.", page)
                self.assertNotIn(f"/alerts/{self.alert_id}", page)

    def test_alert_detail_displays_evidence(self):
        response = self.client.get(f"/alerts/{self.alert_id}")

        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn("1 events linked to this alert.", page)
        self.assertIn("<td>alice</td>", page)
        self.assertIn("<td>failure</td>", page)
        self.assertIn("<td>2</td>", page)

    def test_unknown_alert_returns_404(self):
        response = self.client.get("/alerts/does-not-exist")

        self.assertEqual(response.status_code, 404)

    def test_detail_escapes_html_in_username(self):
        username = "<script>alert('test')</script>"
        event = {
            "event_id": 2,
            "timestamp": "2026-11-01T10:01:00+00:00",
            "username": username,
            "source_ip": "192.0.2.20",
            "result": "failure",
        }
        alert = {
            "rule": "repeated_failures",
            "source_ip": event["source_ip"],
            "start_time": event["timestamp"],
            "end_time": event["timestamp"],
            "failure_count": 1,
            "evidence": [event],
        }

        save_events(dashboard.DATABASE_PATH, [event], [alert], 1, 5)

        alert_id = dashboard.query_database(
            "SELECT alert_id FROM alerts WHERE source_ip = ?",
            (event["source_ip"],),
        )[0]["alert_id"]

        response = self.client.get(f"/alerts/{alert_id}")

        self.assertEqual(response.status_code, 200)
        page = response.get_data(as_text=True)
        self.assertIn("&lt;script&gt;", page)
        self.assertNotIn("<script>", page)


if __name__ == "__main__":
    unittest.main()