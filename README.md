# authlog-detect

I built this project to practise the SOC workflow from detecting suspicious
login activity to reviewing the evidence behind an alert. The detector
reads authentication events from a CSV and emits alerts in text or JSON.
The local Flask dashboard shows each alert alongside its supporting events.

## Try it with the sample data

Run this from the repository root with Python 3.12. The CLI uses the
standard library.

```bash
python3 authlog_detect.py data/sample.csv
```

In the fictional sample, one source IP generates five failed logins for
`alice` between 10:00 and 10:02:30 UTC, followed by a successful login at
10:03 UTC. The detector raises two alerts using the same underlying events.

| Alert | What triggered it |
|---|---|
| Repeated failures | Five failures from `192.0.2.10` within the five-minute window |
| Success after failures | A successful login for `alice` from the same IP after those five failures |

[Read the sample investigation](docs/sample-investigation.md) for the timeline,
possible explanations and checks that would inform an escalation decision.

## Detection rules

The default threshold is 5 and the default window is 5 minutes.

| Rule | What it looks for |
|---|---|
| Repeated failures | Failed logins from the same source IP within the window. |
| Possible password spraying | Failed logins against distinct usernames from the same source IP within the window. |
| Success after failures | A successful login after repeated failures for the same username and source IP. |

The threshold controls the number of failures for the first and third rules,
and the number of distinct usernames for the second rule.

Each rule reports its first match per source IP, or per username/IP pair for
success after failures. Alerts include the supporting events.

## Setup

You need Python with the `venv` module available.

From the project folder, create and activate a virtual environment:

```bash
python3 -m venv .venv
source .venv/bin/activate
```

Install the dashboard dependency:

```bash
python -m pip install -r requirements.txt
```

The detector itself uses Python's standard library.

## Input format

The CSV must contain these columns:

```csv
timestamp,username,source_ip,result
2026-11-01T10:00:00Z,alice,192.0.2.10,failure
2026-11-01T10:03:00Z,alice,192.0.2.10,success
```

- Timestamps must use ISO format with a timezone offset, such as `Z` or `+00:00`.
- Source IPs must be valid IPv4 or IPv6 addresses.
- Login results must be `failure` or `success`.
- All four required fields must have values.

The bundled sample data is fictional.

## CLI options

Choose a threshold and time window:

```bash
python authlog_detect.py data/sample.csv --threshold 6 --window-minutes 10
```

Display JSON:

```bash
python authlog_detect.py data/sample.csv --format json
```

Save JSON to a file:

```bash
python authlog_detect.py data/sample.csv --format json > alerts.json
```

Show all command-line options:

```bash
python authlog_detect.py --help
```

## Input validation

Missing files and missing required CSV headers produce an error.

Rows with empty required values, extra CSV values, invalid IP addresses,
unsupported results or invalid timestamps are skipped with a warning.
Warnings go to standard error, keeping JSON output separate.

Try the invalid-input sample:

```bash
python authlog_detect.py data/invalid_sample.csv --format json
```

This produces warnings and an empty JSON list.

## SQLite storage

Save events, alerts and their evidence links:

```bash
python authlog_detect.py data/sample.csv --database authlog.sqlite
```

The database contains four tables:

| Table | Contents |
|---|---|
| `imports` | Fingerprints identifying imported records. |
| `events` | Valid authentication events. |
| `alerts` | Detection results and the parameters used. |
| `alert_events` | Links between alerts and their supporting events. |

Repeating an identical import and analysis does not create duplicate records.
Writes are transactional, so a failed evidence relationship rolls back the
import's changes.

## Local dashboard

First generate `authlog.sqlite` using the command above. Then start the dashboard:

```bash
python dashboard.py
```

Open http://127.0.0.1:5000 in your browser.

You can:

- List saved alerts.
- Filter by detection rule or exact source IP.
- Open an alert to inspect its parameters and supporting events.
- View the detection details as JSON.

The dashboard reads `authlog.sqlite` from the project folder in read-only mode.
Press Ctrl+C in the terminal to stop the server.

## Tests

With the virtual environment activated, run:

```bash
python -m unittest -v
```

The test suite covers:

- Detection thresholds and time boundaries.
- Distinct usernames for password spraying.
- Matching usernames and IPs for success after failures.
- Evidence filtering and ordering.
- CSV validation and command-line JSON output.
- Repeated imports and transactional rollback.
- Dashboard filters, evidence pages, missing alerts and HTML escaping.

## Limitations

- Alerts indicate activity worth investigating. Several users may share an IP,
  and a successful login after failures may be someone correcting their password.
- The detector processes a complete file in memory and reports the first match
  for each rule and grouping.
- Success after failures includes failures exactly one window before the success.
  Failures sharing the success timestamp are excluded because their order is
  uncertain.
- Evidence includes all matching events inside the alert's interval, so it may
  contain more failures than the minimum threshold.
- Event IDs are CSV row numbers within an import.
- Duplicate prevention applies to identical parsed imports. Partially overlapping
  files are treated as separate imports, and events are analysed per input file.
- The dashboard is intended for local use and has no user authentication.

## Screenshots

The dashboard lists saved alerts and supports filtering by rule and source IP.

![Dashboard showing authentication alerts](docs/screenshots/alerts.png)

Opening an alert shows the events that triggered it. This example contains
five failed logins followed by a successful login for the same account and IP.

![Alert detail showing supporting login events](docs/screenshots/alert-detail.png)

