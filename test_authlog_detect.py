import unittest
from datetime import datetime, timedelta, timezone
import json
import subprocess
import sys
import tempfile
import sqlite3
from pathlib import Path

from authlog_detect import (
    attach_evidence,
    detect_password_spraying,
    detect_repeated_failures,
    detect_success_after_failures,
    save_events,
)

class DetectionTests(unittest.TestCase):
    def setUp(self):
        self.start = datetime(2026, 11, 1, 10, 0, tzinfo=timezone.utc)
        self.window = timedelta(minutes=5)
        self.threshold = 5
        self.source_ip = "192.0.2.10"

    def time_at(self, seconds):
        return self.start + timedelta(seconds=seconds)

    def test_repeated_failures_at_window_boundary(self):
        failures = {
            self.source_ip: [
                (self.time_at(seconds), "alice")
                for seconds in (0, 60, 120, 180, 300)
            ]
        }

        alerts = detect_repeated_failures(
            failures, self.threshold, self.window
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "repeated_failures")
        self.assertEqual(alerts[0]["source_ip"], self.source_ip)
        self.assertEqual(alerts[0]["failure_count"], 5)
        self.assertEqual(alerts[0]["start_time"], self.start.isoformat())
        self.assertEqual(
            alerts[0]["end_time"], self.time_at(300).isoformat()
        )

    def test_repeated_failures_outside_window(self):
        failures = {
            self.source_ip: [
                (self.time_at(seconds), "alice")
                for seconds in (0, 60, 120, 180, 301)
            ]
        }

        alerts = detect_repeated_failures(
            failures, self.threshold, self.window
        )

        self.assertEqual(alerts, [])

    def test_repeated_failures_below_threshold(self):
        failures = {
            self.source_ip: [
                (self.time_at(seconds), "alice")
                for seconds in (0, 60, 120, 180)
            ]
        }

        alerts = detect_repeated_failures(
            failures, self.threshold, self.window
        )

        self.assertEqual(alerts, [])

    def test_repeated_failures_are_separate_for_each_ip(self):
        failures = {
            self.source_ip: [
                (self.time_at(seconds), "alice")
                for seconds in (0, 60, 120)
            ],
            "192.0.2.20": [
                (self.time_at(seconds), "alice")
                for seconds in (180, 240)
            ],
        }

        alerts = detect_repeated_failures(
            failures, self.threshold, self.window
        )

        self.assertEqual(alerts, [])

    def test_repeated_failures_find_later_window_in_unsorted_input(self):
        failures = {
            self.source_ip: [
                (self.time_at(seconds), "alice")
                for seconds in (600, 0, 420, 480, 540, 360)
            ]
        }

        alerts = detect_repeated_failures(
            failures, self.threshold, self.window
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(
            alerts[0]["start_time"], self.time_at(360).isoformat()
        )
        self.assertEqual(
            alerts[0]["end_time"], self.time_at(600).isoformat()
        )

    def test_password_spraying_at_window_boundary(self):
        failures = {
            self.source_ip: [
                (self.time_at(0), "alice"),
                (self.time_at(60), "bob"),
                (self.time_at(120), "carol"),
                (self.time_at(180), "dan"),
                (self.time_at(300), "eve"),
            ]
        }

        alerts = detect_password_spraying(
            failures, self.threshold, self.window
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "password_spraying")
        self.assertEqual(alerts[0]["account_count"], 5)
        self.assertEqual(
            alerts[0]["usernames"],
            ["alice", "bob", "carol", "dan", "eve"],
        )

    def test_password_spraying_requires_distinct_accounts(self):
        failures = {
            self.source_ip: [
                (self.time_at(0), "alice"),
                (self.time_at(30), "alice"),
                (self.time_at(60), "bob"),
                (self.time_at(120), "carol"),
                (self.time_at(180), "dan"),
            ]
        }

        alerts = detect_password_spraying(
            failures, self.threshold, self.window
        )

        self.assertEqual(alerts, [])

    def test_password_spraying_outside_window(self):
        failures = {
            self.source_ip: [
                (self.time_at(0), "alice"),
                (self.time_at(60), "bob"),
                (self.time_at(120), "carol"),
                (self.time_at(180), "dan"),
                (self.time_at(301), "eve"),
            ]
        }

        alerts = detect_password_spraying(
            failures, self.threshold, self.window
        )

        self.assertEqual(alerts, [])

    def test_success_after_failures_at_window_boundary(self):
        events = {
            ("alice", self.source_ip): [
                (self.time_at(0), "failure"),
                (self.time_at(60), "failure"),
                (self.time_at(120), "failure"),
                (self.time_at(180), "failure"),
                (self.time_at(240), "failure"),
                (self.time_at(300), "success"),
            ]
        }

        alerts = detect_success_after_failures(
            events, self.threshold, self.window
        )

        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "success_after_failures")
        self.assertEqual(alerts[0]["username"], "alice")
        self.assertEqual(alerts[0]["source_ip"], self.source_ip)
        self.assertEqual(alerts[0]["failure_count"], 5)
        self.assertEqual(
            alerts[0]["end_time"], self.time_at(300).isoformat()
        )

    def test_success_after_failures_outside_window(self):
        events = {
            ("alice", self.source_ip): [
                (self.time_at(0), "failure"),
                (self.time_at(60), "failure"),
                (self.time_at(120), "failure"),
                (self.time_at(180), "failure"),
                (self.time_at(240), "failure"),
                (self.time_at(301), "success"),
            ]
        }

        alerts = detect_success_after_failures(
            events, self.threshold, self.window
        )

        self.assertEqual(alerts, [])

    def test_success_excludes_failures_with_same_timestamp(self):
        events = {
            ("alice", self.source_ip): [
                (self.time_at(0), "failure"),
                (self.time_at(60), "failure"),
                (self.time_at(120), "failure"),
                (self.time_at(180), "failure"),
                (self.time_at(240), "failure"),
                (self.time_at(240), "success"),
            ]
        }

        alerts = detect_success_after_failures(
            events, self.threshold, self.window
        )

        self.assertEqual(alerts, [])

    def test_success_requires_matching_account_and_ip(self):
        failures = [
            (self.time_at(seconds), "failure")
            for seconds in (0, 30, 60, 90, 120)
        ]
        events = {
            ("alice", self.source_ip): failures,
            ("bob", self.source_ip): [
                (self.time_at(180), "success")
            ],
            ("alice", "192.0.2.20"): [
                (self.time_at(180), "success")
            ],
        }

        alerts = detect_success_after_failures(
            events, self.threshold, self.window
        )

        self.assertEqual(alerts, [])

    def test_all_rules_handle_empty_input(self):
        for detector in (
            detect_repeated_failures,
            detect_password_spraying,
            detect_success_after_failures,
        ):
            with self.subTest(rule=detector.__name__):
                alerts = detector({}, self.threshold, self.window)

                self.assertEqual(alerts, [])

    def test_failure_evidence_excludes_other_ips_successes_and_old_events(self):
        alerts = [{
            "rule": "repeated_failures",
            "source_ip": self.source_ip,
            "start_time": self.time_at(0).isoformat(),
            "end_time": self.time_at(300).isoformat(),
        }]
        events = [
            {
                "event_id": 2,
                "timestamp": self.time_at(0).isoformat(),
                "username": "alice",
                "source_ip": self.source_ip,
                "result": "failure",
            },
            {
                "event_id": 3,
                "timestamp": self.time_at(60).isoformat(),
                "username": "alice",
                "source_ip": "192.0.2.20",
                "result": "failure",
            },
            {
                "event_id": 4,
                "timestamp": self.time_at(120).isoformat(),
                "username": "alice",
                "source_ip": self.source_ip,
                "result": "success",
            },
            {
                "event_id": 5,
                "timestamp": self.time_at(-1).isoformat(),
                "username": "alice",
                "source_ip": self.source_ip,
                "result": "failure",
            },
        ]

        attach_evidence(alerts, events)

        evidence_ids = [
            event["event_id"] for event in alerts[0]["evidence"]
        ]
        self.assertEqual(evidence_ids, [2])

    def test_success_evidence_matches_account_and_orders_events(self):
        alerts = [{
            "rule": "success_after_failures",
            "source_ip": self.source_ip,
            "username": "alice",
            "start_time": self.time_at(0).isoformat(),
            "end_time": self.time_at(300).isoformat(),
        }]
        events = [
            {
                "event_id": 3,
                "timestamp": self.time_at(300).isoformat(),
                "username": "alice",
                "source_ip": self.source_ip,
                "result": "success",
            },
            {
                "event_id": 2,
                "timestamp": self.time_at(0).isoformat(),
                "username": "alice",
                "source_ip": self.source_ip,
                "result": "failure",
            },
            {
                "event_id": 4,
                "timestamp": self.time_at(60).isoformat(),
                "username": "bob",
                "source_ip": self.source_ip,
                "result": "failure",
            },
            {
                "event_id": 5,
                "timestamp": self.time_at(300).isoformat(),
                "username": "alice",
                "source_ip": self.source_ip,
                "result": "failure",
            },
            {
                "event_id": 6,
                "timestamp": self.time_at(120).isoformat(),
                "username": "alice",
                "source_ip": self.source_ip,
                "result": "success",
            },
        ]

        attach_evidence(alerts, events)

        evidence_ids = [
            event["event_id"] for event in alerts[0]["evidence"]
        ]
        self.assertEqual(evidence_ids, [2, 3])


class CsvInputTests(unittest.TestCase):
    def run_cli(self, csv_text):
        script_path = Path(__file__).parent / "authlog_detect.py"

        with tempfile.TemporaryDirectory() as directory:
            input_path = Path(directory) / "input.csv"
            input_path.write_text(csv_text, encoding="utf-8")

            return subprocess.run(
                [
                    sys.executable,
                    str(script_path),
                    str(input_path),
                    "--format",
                    "json",
                ],
                capture_output=True,
                text=True,
                timeout=10,
            )

    def test_valid_csv_produces_alerts(self):
        csv_text = (
            "timestamp,username,source_ip,result\n"
            "2026-11-01T10:00:00Z,alice,192.0.2.10,failure\n"
            "2026-11-01T10:00:30Z,alice,192.0.2.10,failure\n"
            "2026-11-01T10:01:00Z,alice,192.0.2.10,failure\n"
            "2026-11-01T10:01:30Z,alice,192.0.2.10,failure\n"
            "2026-11-01T10:02:00Z,alice,192.0.2.10,failure\n"
            "2026-11-01T10:03:00Z,alice,192.0.2.10,success\n"
        )

        result = self.run_cli(csv_text)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")

        alerts = json.loads(result.stdout)
        self.assertEqual(
            [alert["rule"] for alert in alerts],
            ["repeated_failures", "success_after_failures"],
        )
        self.assertEqual(len(alerts[0]["evidence"]), 5)
        self.assertEqual(len(alerts[1]["evidence"]), 6)

    def test_missing_header_column_is_rejected(self):
        csv_text = (
            "timestamp,username,result\n"
            "2026-11-01T10:00:00Z,alice,failure\n"
        )

        result = self.run_cli(csv_text)

        self.assertEqual(result.returncode, 2)
        self.assertIn("missing required columns: source_ip", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_empty_file_is_rejected(self):
        result = self.run_cli("")

        self.assertEqual(result.returncode, 2)
        self.assertIn("missing required columns", result.stderr)

    def test_invalid_rows_are_skipped(self):
        header = "timestamp,username,source_ip,result\n"
        cases = [
            (
                "2026-11-01T10:00:00Z,,192.0.2.10,failure\n",
                "missing values for username",
            ),
            (
                "2026-11-01T10:00:00Z,alice,not-an-ip,failure\n",
                "invalid source IP",
            ),
            (
                "2026-11-01T10:00:00Z,alice,192.0.2.10,unknown\n",
                "unknown result",
            ),
            (
                "2026-11-01T10:00:00Z,alice\n",
                "missing values",
            ),
            (
                "2026-11-01T10:00:00Z,alice,192.0.2.10,failure,extra\n",
                "extra CSV values",
            ),
            (
                "bad-date,alice,192.0.2.10,failure\n",
                "invalid timestamp",
            ),
            (
                "2026-11-01T10:00:00,alice,192.0.2.10,failure\n",
                "missing timezone",
            ),
        ]

        for row, expected_warning in cases:
            with self.subTest(warning=expected_warning):
                result = self.run_cli(header + row)

                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(expected_warning, result.stderr)
                self.assertEqual(json.loads(result.stdout), [])

    def test_scan_continues_after_invalid_row(self):
        csv_text = (
            "timestamp,username,source_ip,result\n"
            "bad-date,alice,192.0.2.10,failure\n"
            "2026-11-01T10:00:00Z,alice,192.0.2.10,failure\n"
            "2026-11-01T10:00:30Z,alice,192.0.2.10,failure\n"
            "2026-11-01T10:01:00Z,alice,192.0.2.10,failure\n"
            "2026-11-01T10:01:30Z,alice,192.0.2.10,failure\n"
            "2026-11-01T10:02:00Z,alice,192.0.2.10,failure\n"
        )

        result = self.run_cli(csv_text)

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Skipping row 2: invalid timestamp", result.stderr)

        alerts = json.loads(result.stdout)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "repeated_failures")


class StorageTests(unittest.TestCase):
    def test_repeated_import_preserves_events_without_duplicates(self):
        events = [
            {
                "event_id": 2,
                "timestamp": "2026-11-01T10:00:00+00:00",
                "username": "alice",
                "source_ip": "192.0.2.10",
                "result": "failure",
            },
            {
                "event_id": 3,
                "timestamp": "2026-11-01T10:01:00+00:00",
                "username": "alice",
                "source_ip": "192.0.2.10",
                "result": "success",
            },
        ]

        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "events.sqlite"

            save_events(database_path, events)
            save_events(database_path, events)

            connection = sqlite3.connect(database_path)

            try:
                import_count = connection.execute(
                    "SELECT COUNT(*) FROM imports"
                ).fetchone()[0]

                stored_events = connection.execute(
                    """
                    SELECT event_id, timestamp, username, source_ip, result
                    FROM events
                    ORDER BY event_id
                    """
                ).fetchall()
            finally:
                connection.close()

        self.assertEqual(import_count, 1)
        self.assertEqual(
            stored_events,
            [
                (
                    event["event_id"],
                    event["timestamp"],
                    event["username"],
                    event["source_ip"],
                    event["result"],
                )
                for event in events
            ],
        )


    def test_repeated_analysis_preserves_alert_and_evidence(self):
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

        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "alerts.sqlite"

            save_events(database_path, [event], [alert], 1, 5)
            save_events(database_path, [event], [alert], 1, 5)

            connection = sqlite3.connect(database_path)

            try:
                stored_alerts = connection.execute(
                    """
                    SELECT rule, source_ip, threshold,
                           window_minutes, details_json
                    FROM alerts
                    """
                ).fetchall()

                linked_events = connection.execute(
                    """
                    SELECT events.event_id, events.username, events.result
                    FROM alert_events
                    JOIN events
                      ON events.import_id = alert_events.import_id
                     AND events.event_id = alert_events.event_id
                    """
                ).fetchall()

                foreign_key_errors = connection.execute(
                    "PRAGMA foreign_key_check"
                ).fetchall()
            finally:
                connection.close()

        self.assertEqual(len(stored_alerts), 1)

        rule, source_ip, threshold, window_minutes, details_json = (
            stored_alerts[0]
        )

        self.assertEqual(rule, "repeated_failures")
        self.assertEqual(source_ip, "192.0.2.10")
        self.assertEqual(threshold, 1)
        self.assertEqual(window_minutes, 5)
        self.assertEqual(
            json.loads(details_json),
            {
                key: value
                for key, value in alert.items()
                if key != "evidence"
            },
        )
        self.assertEqual(linked_events, [(2, "alice", "failure")])
        self.assertEqual(foreign_key_errors, [])

    def test_invalid_evidence_rolls_back_import(self):
        event = {
            "event_id": 2,
            "timestamp": "2026-11-01T10:00:00+00:00",
            "username": "alice",
            "source_ip": "192.0.2.10",
            "result": "failure",
        }
        missing_event = dict(event, event_id=999)

        alert = {
            "rule": "repeated_failures",
            "source_ip": "192.0.2.10",
            "start_time": event["timestamp"],
            "end_time": event["timestamp"],
            "failure_count": 1,
            "evidence": [missing_event],
        }

        with tempfile.TemporaryDirectory() as directory:
            database_path = Path(directory) / "alerts.sqlite"

            # This alert references an event that wasn't imported.
            # The failed relationship must roll back the whole import.
            with self.assertRaises(sqlite3.IntegrityError):
                save_events(database_path, [event], [alert], 1, 5)

            connection = sqlite3.connect(database_path)

            try:
                for table in (
                    "imports",
                    "events",
                    "alerts",
                    "alert_events",
                ):
                    with self.subTest(table=table):
                        count = connection.execute(
                            f"SELECT COUNT(*) FROM {table}"
                        ).fetchone()[0]
                        self.assertEqual(count, 0)
            finally:
                connection.close()


if __name__ == "__main__":
    unittest.main()