"""SOC-Lite main orchestrator starting all background collectors and Flask server."""

import atexit
import os
import signal
import sys
import threading

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Initialize unified stdout/stderr logging before importing collectors
import logger  # noqa: F401
import database
from app import app
from collectors import linux_event_receiver, win_event_log
from health_checker import system_health
from monitors import file_monitor, process_monitor, usb_monitor

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PID_FILE = os.path.join(BASE_DIR, "soc_lite.pid")


def _load_runtime_config():
    cfg = database.load_machine_config()
    if not os.environ.get("SOC_AGENT_TOKEN"):
        cfg_tok = str(cfg.get("soc_agent_token") or "").strip()
        if cfg_tok and not cfg_tok.startswith("<"):
            os.environ["SOC_AGENT_TOKEN"] = cfg_tok
    return cfg


def _write_pid_file():
    try:
        with open(PID_FILE, "w", encoding="utf-8") as fh:
            fh.write(str(os.getpid()))
    except OSError as exc:
        print(f"[Main] WARNING: Could not write PID file: {exc}")


def _remove_pid_file():
    try:
        if os.path.exists(PID_FILE):
            with open(PID_FILE, "r", encoding="utf-8") as fh:
                content = fh.read().strip()
            if content == str(os.getpid()):
                os.remove(PID_FILE)
    except OSError:
        pass


def main():
    cfg = _load_runtime_config()
    database.init_db()

    stop_event = threading.Event()
    _write_pid_file()

    def _cleanup():
        stop_event.set()
        _remove_pid_file()

    atexit.register(_cleanup)

    def _sig_handler(signum, frame):
        print("[Main] Shutdown signal received; stopping SOC-Lite...")
        _cleanup()
        sys.exit(0)

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)

    print("=" * 64)
    print("SOC-Lite Host-Based Security Operations Center Starting")
    print("=" * 64)

    if not linux_event_receiver.get_expected_token():
        print(
            "[Main] WARNING: SOC_AGENT_TOKEN is not configured. "
            "Remote Linux log ingestion (/api/linux/logs) will fail closed (401)."
        )
    else:
        print("[Main] SOC_AGENT_TOKEN loaded for authenticated Linux telemetry.")

    win_event_log.start_collector(stop_event)
    system_health.start_health_checker(stop_event)
    process_monitor.start_process_monitor(stop_event)
    file_monitor.start_file_monitor(stop_event)
    usb_monitor.start_usb_monitor(stop_event)

    host = os.environ.get("SOC_HOST") or cfg.get("host") or "127.0.0.1"
    port = int(os.environ.get("SOC_PORT") or cfg.get("port") or 5000)

    print(f"[Main] Dashboard listening on http://{host}:{port}")
    if host == "0.0.0.0":
        print(
            "[Main] SECURITY NOTICE: Bound to 0.0.0.0 without dashboard RBAC. "
            "Ensure firewall restricts port access to trusted lab/LAN hosts only."
        )

    try:
        app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)
    except KeyboardInterrupt:
        print("[Main] KeyboardInterrupt received; shutting down.")
    finally:
        _cleanup()


if __name__ == "__main__":
    main()
