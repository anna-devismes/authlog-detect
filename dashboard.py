import sqlite3
from pathlib import Path
import json

from flask import Flask, abort, render_template, request


app = Flask(__name__)
DATABASE_PATH = Path(__file__).parent / "authlog.sqlite"


def query_database(sql, parameters=()):
    # Read-only mode prevents the dashboard from changing the scan results.
    database_uri = DATABASE_PATH.resolve().as_uri() + "?mode=ro"
    connection = sqlite3.connect(database_uri, uri=True)
    connection.row_factory = sqlite3.Row

    try:
        return connection.execute(sql, parameters).fetchall()
    finally:
        connection.close()


@app.get("/")
def index():
    selected_rule = request.args.get("rule", "").strip()
    selected_ip = request.args.get("ip", "").strip()

    sql = """
        SELECT alert_id, rule, source_ip, start_time, end_time,
               threshold, window_minutes
        FROM alerts
        WHERE 1 = 1
    """
    parameters = []

    if selected_rule:
        sql += " AND rule = ?"
        parameters.append(selected_rule)

    if selected_ip:
        sql += " AND source_ip = ?"
        parameters.append(selected_ip)

    sql += " ORDER BY julianday(end_time) DESC, alert_id"

    try:
        alerts = query_database(sql, parameters)
        rules = query_database(
            "SELECT DISTINCT rule FROM alerts ORDER BY rule"
        )
    except sqlite3.Error:
        app.logger.exception("Could not read the alert database")
        return (
            "Could not read authlog.sqlite. "
            "Generate it with the detector before opening the dashboard.",
            503,
        )

    return render_template(
        "alerts.html",
        alerts=alerts,
        rules=rules,
        selected_rule=selected_rule,
        selected_ip=selected_ip,
    )

@app.get("/alerts/<alert_id>")
def alert_detail(alert_id):
    try:
        alerts = query_database(
            """
            SELECT alert_id, rule, source_ip, start_time, end_time,
                   threshold, window_minutes, details_json
            FROM alerts
            WHERE alert_id = ?
            """,
            (alert_id,),
        )

        if not alerts:
            abort(404)

        alert = alerts[0]

        evidence = query_database(
            """
            SELECT events.event_id, events.timestamp,
                   events.username, events.source_ip, events.result
            FROM alert_events
            JOIN events
              ON events.import_id = alert_events.import_id
             AND events.event_id = alert_events.event_id
            WHERE alert_events.alert_id = ?
            ORDER BY julianday(events.timestamp), events.event_id
            """,
            (alert_id,),
        )
    except sqlite3.Error:
        app.logger.exception("Could not read alert evidence")
        return "Could not read the alert evidence.", 503

    details = json.loads(alert["details_json"])

    return render_template(
        "alert_detail.html",
        alert=alert,
        evidence=evidence,
        details=details,
    )

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)