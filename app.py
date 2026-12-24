"""Flask web application and REST API endpoints for SOC-Lite."""

import os
import sys

from flask import Flask, jsonify, render_template, request

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
from collectors import linux_event_receiver
import database
import logger

app = Flask(__name__, template_folder="templates")


@app.after_request
def _add_security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "same-origin"
    return response


@app.route("/", methods=["GET"])
def index():
    """Render the single-page SOC-Lite dashboard."""
    return render_template("index.html")


@app.route("/api/alerts", methods=["GET"])
def api_alerts():
    """Return recent alerts or all alerts when all=true."""
    show_all = str(request.args.get("all", "")).lower() in ("1", "true", "yes")
    if show_all:
        alerts = database.get_recent_alerts(limit=None)
    else:
        try:
            limit = int(request.args.get("limit", 20))
        except ValueError:
            limit = 20
        alerts = database.get_recent_alerts(limit=max(1, min(limit, 5000)))
    return jsonify(alerts)


@app.route("/api/alerts/filter", methods=["GET"])
def api_alerts_filter():
    """Return alerts filtered by comma-separated event_type values."""
    raw_types = request.args.get("types", "")
    types_list = [t.strip() for t in raw_types.split(",") if t.strip()]
    try:
        limit = int(request.args.get("limit", 200))
    except ValueError:
        limit = 200
    rows = database.get_alerts_by_types(types_list, limit=max(1, min(limit, 5000)))
    return jsonify(rows)


@app.route("/api/health", methods=["GET"])
def api_health():
    """Return the latest endpoint security health snapshot."""
    return jsonify(database.get_latest_health())


@app.route("/api/stats", methods=["GET"])
def api_stats():
    """Return severity counts, security category metrics, and USB counters."""
    sev = database.get_severity_stats()
    cats = database.get_category_counts()
    payload = {}
    payload.update(sev)
    payload.update(cats)
    payload["HIGH_RISK"] = sev.get("HIGH", 0) + sev.get("CRITICAL", 0)
    return jsonify(payload)


@app.route("/api/logs", methods=["GET"])
def api_logs():
    """Return the last 40 parsed lines from soc_lite.log."""
    try:
        limit = int(request.args.get("limit", 40))
    except ValueError:
        limit = 40
    return jsonify(logger.get_log_lines(limit=max(1, min(limit, 500))))


@app.route("/api/usb", methods=["GET"])
def api_usb():
    """Return recent USB device insertion/removal events."""
    try:
        limit = int(request.args.get("limit", 200))
    except ValueError:
        limit = 200
    return jsonify(database.get_usb_events(limit=max(1, min(limit, 2000))))


@app.route("/api/usb/transfers", methods=["GET"])
def api_usb_transfers():
    """Return recent USB file transfer telemetry records."""
    try:
        limit = int(request.args.get("limit", 200))
    except ValueError:
        limit = 200
    return jsonify(database.get_file_transfers(limit=max(1, min(limit, 2000))))


@app.route("/api/usb/stats", methods=["GET"])
def api_usb_stats():
    """Return aggregate USB device and transfer statistics."""
    return jsonify(database.get_usb_stats())


@app.route("/api/linux/logs", methods=["POST"])
def api_linux_logs():
    """Bearer-authenticated ingestion endpoint for remote Linux agents."""
    if not linux_event_receiver.is_ip_allowed(request.remote_addr):
        return jsonify({"error": "Forbidden: client IP not in allowed_agent_ips"}), 403

    auth_header = request.headers.get("Authorization", "")
    ok, reason = linux_event_receiver.verify_bearer_token(auth_header)
    if not ok:
        return jsonify({"error": reason}), 401

    payload = request.get_json(silent=True)
    _, result, status_code = linux_event_receiver.process_linux_payload(payload)
    return jsonify(result), status_code


@app.route("/api/linux/events", methods=["GET"])
def api_linux_events():
    """Return recent remote Linux endpoint events."""
    try:
        limit = int(request.args.get("limit", 200))
    except ValueError:
        limit = 200
    return jsonify(database.get_linux_events(limit=max(1, min(limit, 2000))))


@app.route("/api/linux/stats", methods=["GET"])
def api_linux_stats():
    """Return aggregate Linux telemetry metrics."""
    return jsonify(database.get_linux_stats())


if __name__ == "__main__":
    database.init_db()
    cfg = database.load_machine_config()
    host = os.environ.get("SOC_HOST") or cfg.get("host") or "127.0.0.1"
    port = int(os.environ.get("SOC_PORT") or cfg.get("port") or 5000)
    app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)
