import argparse
import csv
import json
import sys
import hashlib
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path
from ipaddress import ip_address


def detect_repeated_failures(failures_by_ip, threshold, window):
    alerts = []

    for source_ip, failures in failures_by_ip.items():
        timestamps = sorted(timestamp for timestamp, username in failures)

        # The times are sorted, so if the first and last failures
        # in the group fit in the window, the ones in between do too.
        for index in range(threshold - 1, len(timestamps)):
            first = timestamps[index - threshold + 1]
            last = timestamps[index]

            if last - first <= window:
                alerts.append({
                    "rule": "repeated_failures",
                    "source_ip": source_ip,
                    "start_time": first.isoformat(),
                    "end_time": last.isoformat(),
                    "failure_count": threshold,
                })
                break

    return alerts


def detect_password_spraying(failures_by_ip, threshold, window):
    alerts = []

    for source_ip, failures in failures_by_ip.items():
        sorted_failures = sorted(failures, key=lambda failure: failure[0])

        for start_index, (start_time, _) in enumerate(sorted_failures):
            # Multiple failures against one username only count
            # once when looking for password spraying.
            usernames = set()

            for index in range(start_index, len(sorted_failures)):
                timestamp, username = sorted_failures[index]

                if timestamp - start_time > window:
                    break

                usernames.add(username)

                if len(usernames) >= threshold:
                    alerts.append({
                        "rule": "password_spraying",
                        "source_ip": source_ip,
                        "start_time": start_time.isoformat(),
                        "end_time": timestamp.isoformat(),
                        "account_count": len(usernames),
                        "usernames": sorted(usernames),
                    })
                    break

            if len(usernames) >= threshold:
                break

    return alerts


def detect_success_after_failures(events_by_account_and_ip, threshold, window):
    alerts = []

    for (username, source_ip), events in events_by_account_and_ip.items():
        sorted_events = sorted(events, key=lambda event: event[0])
        failure_times = []

        for timestamp, result in sorted_events:
            if result == "failure":
                failure_times.append(timestamp)
                continue

            # The successful login sets the end of the window.
            # A failure exactly one window earlier counts.
            # If it has the same timestamp as the success,
            # we can't tell which happened first.
            recent_failures = [
                failure_time
                for failure_time in failure_times
                if timestamp - window <= failure_time < timestamp
            ]

            if len(recent_failures) >= threshold:
                alerts.append({
                    "rule": "success_after_failures",
                    "source_ip": source_ip,
                    "username": username,
                    "start_time": recent_failures[0].isoformat(),
                    "end_time": timestamp.isoformat(),
                    "failure_count": len(recent_failures),
                    "window_minutes": window.total_seconds() / 60,
                })
                break

    return alerts


def attach_evidence(alerts, events):
    for alert in alerts:
        start_time = datetime.fromisoformat(alert["start_time"])
        end_time = datetime.fromisoformat(alert["end_time"])
        evidence = []

        for event in events:
            if event["source_ip"] != alert["source_ip"]:
                continue

            timestamp = datetime.fromisoformat(event["timestamp"])

            if not start_time <= timestamp <= end_time:
                continue

            if alert["rule"] == "success_after_failures":
                if event["username"] != alert["username"]:
                    continue

                # Failures must happen before the successful login.
                # A matching success at the end completes the evidence.
                is_failure = (
                    event["result"] == "failure"
                    and timestamp < end_time
                )
                is_success = (
                    event["result"] == "success"
                    and timestamp == end_time
                )

                if not (is_failure or is_success):
                    continue

            elif event["result"] != "failure":
                continue

            evidence.append(event)

        evidence.sort(
            key=lambda event: (
                datetime.fromisoformat(event["timestamp"]),
                event["event_id"],
            )
        )

        alert["evidence"] = evidence



def print_alerts(alerts):
    for alert in alerts:
        if alert["rule"] == "repeated_failures":
            print(
                f"ALERT {alert['source_ip']}: "
                f"{alert['failure_count']} failed logins "
                f"from {alert['start_time']} to {alert['end_time']}"
            )

        elif alert["rule"] == "password_spraying":
            print(
                f"ALERT {alert['source_ip']}: possible password spraying "
                f"against {alert['account_count']} accounts "
                f"from {alert['start_time']} to {alert['end_time']}"
            )

        elif alert["rule"] == "success_after_failures":
            print(
                f"ALERT {alert['source_ip']}: {alert['username']} "
                f"logged in successfully at {alert['end_time']} "
                f"after {alert['failure_count']} failed logins "
                f"in the previous {alert['window_minutes']:g} minutes"
            )


def positive_integer(value):
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            "must be a positive integer"
        ) from None

    if number < 1:
        raise argparse.ArgumentTypeError("must be a positive integer")

    return number

def save_events(
    database_path,
    events,
    alerts=None,
    threshold=5,
    window_minutes=5,
):
    if alerts is None:
        alerts = []

    # Identical imported records get the same fingerprint
    serialized_events = json.dumps(
        events,
        sort_keys=True,
        ensure_ascii=False,
    )
    import_id = hashlib.sha256(
        serialized_events.encode("utf-8")
    ).hexdigest()

    connection = sqlite3.connect(database_path)

    try:
        # SQLite needs foreign keys to be enabled before the transaction
        connection.execute("PRAGMA foreign_keys = ON")

        with connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS imports (
                    import_id TEXT PRIMARY KEY
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    import_id TEXT NOT NULL,
                    event_id INTEGER NOT NULL,
                    timestamp TEXT NOT NULL,
                    username TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    result TEXT NOT NULL,
                    PRIMARY KEY (import_id, event_id),
                    FOREIGN KEY (import_id) REFERENCES imports(import_id)
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    alert_id TEXT PRIMARY KEY,
                    import_id TEXT NOT NULL,
                    rule TEXT NOT NULL,
                    source_ip TEXT NOT NULL,
                    start_time TEXT NOT NULL,
                    end_time TEXT NOT NULL,
                    threshold INTEGER NOT NULL,
                    window_minutes INTEGER NOT NULL,
                    details_json TEXT NOT NULL,
                    UNIQUE (alert_id, import_id),
                    FOREIGN KEY (import_id) REFERENCES imports(import_id)
                )
            """)

            connection.execute("""
                CREATE TABLE IF NOT EXISTS alert_events (
                    alert_id TEXT NOT NULL,
                    import_id TEXT NOT NULL,
                    event_id INTEGER NOT NULL,
                    PRIMARY KEY (alert_id, import_id, event_id),
                    FOREIGN KEY (alert_id, import_id)
                        REFERENCES alerts(alert_id, import_id),
                    FOREIGN KEY (import_id, event_id)
                        REFERENCES events(import_id, event_id)
                )
            """)

            connection.execute(
                "INSERT OR IGNORE INTO imports (import_id) VALUES (?)",
                (import_id,),
            )

            connection.executemany(
                """
                INSERT OR IGNORE INTO events (
                    import_id, event_id, timestamp,
                    username, source_ip, result
                )
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        import_id,
                        event["event_id"],
                        event["timestamp"],
                        event["username"],
                        event["source_ip"],
                        event["result"],
                    )
                    for event in events
                ],
            )

            for alert in alerts:
                details = {
                    key: value
                    for key, value in alert.items()
                    if key != "evidence"
                }
                details_json = json.dumps(
                    details,
                    sort_keys=True,
                    ensure_ascii=False,
                )

                # Parameters and evidence are part of the fingerprint,
                # so repeating the same analysis keeps the same alert ID
                fingerprint = json.dumps(
                    {
                        "import_id": import_id,
                        "threshold": threshold,
                        "window_minutes": window_minutes,
                        "details": details,
                        "evidence_ids": sorted(
                            event["event_id"]
                            for event in alert["evidence"]
                        ),
                    },
                    sort_keys=True,
                    ensure_ascii=False,
                )
                alert_id = hashlib.sha256(
                    fingerprint.encode("utf-8")
                ).hexdigest()

                connection.execute(
                    """
                    INSERT OR IGNORE INTO alerts (
                        alert_id, import_id, rule, source_ip,
                        start_time, end_time, threshold,
                        window_minutes, details_json
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        alert_id,
                        import_id,
                        alert["rule"],
                        alert["source_ip"],
                        alert["start_time"],
                        alert["end_time"],
                        threshold,
                        window_minutes,
                        details_json,
                    ),
                )

                connection.executemany(
                    """
                    INSERT OR IGNORE INTO alert_events (
                        alert_id, import_id, event_id
                    )
                    VALUES (?, ?, ?)
                    """,
                    [
                        (alert_id, import_id, event["event_id"])
                        for event in alert["evidence"]
                    ],
                )
    finally:
        connection.close()


def main():
    parser = argparse.ArgumentParser(
        description="Detect suspicious login activity in authentication logs."
    )
    parser.add_argument(
        "input_file",
        type=Path,
        help="path to the authentication CSV file",
    )
    parser.add_argument(
        "--threshold",
        type=positive_integer,
        default=5,
        help="minimum failures or distinct accounts required (default: 5)",
    )
    parser.add_argument(
        "--window-minutes",
        type=positive_integer,
        default=5,
        help="detection window in minutes (default: 5)",
    )
    parser.add_argument(
        "--format",
        choices=("text", "json"),
        default="text",
        help="output format (default: text)",
    )
    parser.add_argument(
        "--database",
        type=Path,
        help="save valid events and alerts to a SQLite database",
    )
    args = parser.parse_args()

    log_path = args.input_file

    try:
        log_file = log_path.open(encoding="utf-8", newline="")
    except OSError as error:
        parser.error(f"cannot open '{log_path}': {error.strerror}")

    with log_file:
        reader = csv.DictReader(log_file)
        required_columns = {"timestamp", "username", "source_ip", "result"}
        missing_columns = required_columns - set(reader.fieldnames or [])

        if missing_columns:
            parser.error(
                "CSV is missing required columns: "
                + ", ".join(sorted(missing_columns))
            )

        failures_by_ip = {}
        events_by_account_and_ip = {}
        events = []

        for line_number, event in enumerate(reader, start=2):
            if None in event:
                print(
                    f"Skipping row {line_number}: extra CSV values",
                    file=sys.stderr,
                )
                continue

            missing_values = [
                column
                for column in sorted(required_columns)
                if not (event[column] or "").strip()
            ]

            if missing_values:
                print(
                    f"Skipping row {line_number}: missing values for "
                    + ", ".join(missing_values),
                    file=sys.stderr,
                )
                continue

            result = event["result"].strip()
            username = event["username"].strip()
            source_ip = event["source_ip"].strip()
            raw_timestamp = event["timestamp"].strip()

            if result not in ("failure", "success"):
                print(
                    f"Skipping row {line_number}: unknown result '{result}'",
                    file=sys.stderr,
                )
                continue

            try:
                source_ip = str(ip_address(source_ip))
            except ValueError:
                print(
                    f"Skipping row {line_number}: invalid source IP",
                    file=sys.stderr,
                )
                continue

            try:
                timestamp = datetime.fromisoformat(
                    raw_timestamp.replace("Z", "+00:00")
                )
            except ValueError:
                print(
                    f"Skipping row {line_number}: invalid timestamp",
                    file=sys.stderr,
                )
                continue

            # Without a timezone offset, we can't reliably tell how far apart
            # this login attempt and the other attempts were.
            if timestamp.utcoffset() is None:
                print(
                    f"Skipping row {line_number}: missing timezone",
                    file=sys.stderr,
                )
                continue

            events.append({
                "event_id": line_number,
                "timestamp": timestamp.isoformat(),
                "username": username,
                "source_ip": source_ip,
                "result": result,
            })

            events_by_account_and_ip.setdefault(
                (username, source_ip), []
            ).append((timestamp, result))

            if result == "failure":
                failures_by_ip.setdefault(source_ip, []).append(
                    (timestamp, username)
                )

    threshold = args.threshold
    window = timedelta(minutes=args.window_minutes)

    alerts = []
    alerts.extend(
        detect_repeated_failures(failures_by_ip, threshold, window)
    )
    alerts.extend(
        detect_password_spraying(failures_by_ip, threshold, window)
    )
    alerts.extend(
        detect_success_after_failures(
            events_by_account_and_ip, threshold, window
        )
    )

    attach_evidence(alerts, events)

    if args.database is not None:
        try:
            save_events(
                args.database,
                events,
                alerts,
                threshold,
                args.window_minutes,
            )
        except (sqlite3.Error, OSError) as error:
            parser.exit(1, f"Database error: {error}\n")

    if args.format == "json":
        print(json.dumps(alerts, indent=2))
    else:
        print_alerts(alerts)


if __name__ == "__main__":
    main()