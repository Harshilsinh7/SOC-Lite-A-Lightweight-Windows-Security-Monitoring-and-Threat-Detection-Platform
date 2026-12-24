"""Background PowerShell-based Windows Defender, Firewall, and AutoUpdate auditor."""

import json
import os
import subprocess
import sys
import threading
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import database

CREATE_NO_WINDOW = 0x08000000 if sys.platform == "win32" else 0
POLL_INTERVAL_SECONDS = 30

_HEALTH_PS_LOCK = threading.Lock()
_HEALTH_PS_PIDS = {}


def _register_health_pid(pid, ttl=15.0):
    now = time.time()
    with _HEALTH_PS_LOCK:
        _HEALTH_PS_PIDS[str(pid)] = now + ttl
        expired = [k for k, exp in _HEALTH_PS_PIDS.items() if exp < now]
        for k in expired:
            _HEALTH_PS_PIDS.pop(k, None)


def is_health_ps_pid(pid):
    """Return True if pid belongs to a recent SOC-Lite system health PowerShell probe."""
    if not pid:
        return False
    now = time.time()
    with _HEALTH_PS_LOCK:
        exp = _HEALTH_PS_PIDS.get(str(pid))
        if exp is None:
            return False
        if exp < now:
            _HEALTH_PS_PIDS.pop(str(pid), None)
            return False
        return True


def _run_ps(command, timeout=15):
    """Execute a PowerShell command silently and return stdout or error string."""
    try:
        proc = subprocess.Popen(
            [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                command,
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=CREATE_NO_WINDOW,
        )
        _register_health_pid(proc.pid, ttl=timeout + 15.0)
        try:
            stdout, stderr = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            return False, "PowerShell health probe timed out"
        _register_health_pid(proc.pid, ttl=15.0)

        if proc.returncode != 0:
            err = (stderr or stdout or "").strip()
            return False, err
        return True, (stdout or "").strip()
    except Exception as exc:
        return False, str(exc)


def check_defender():
    cmd = (
        "Get-MpComputerStatus | "
        "Select-Object -Property RealTimeProtectionEnabled, AntivirusEnabled | "
        "ConvertTo-Json"
    )
    ok, output = _run_ps(cmd)
    if not ok or not output:
        return "Unknown", output or "Unavailable"
    try:
        data = json.loads(output)
        rtp = bool(data.get("RealTimeProtectionEnabled"))
        av = bool(data.get("AntivirusEnabled"))
        if rtp and av:
            return "Active", output
        if rtp or av:
            return "Partial", output
        return "Disabled", output
    except Exception:
        return "Unknown", output


def check_firewall():
    cmd = (
        "Get-NetFirewallProfile | "
        "Select-Object -Property Name, Enabled | "
        "ConvertTo-Json"
    )
    ok, output = _run_ps(cmd)
    if not ok or not output:
        return "Unknown", output or "Unavailable"
    try:
        data = json.loads(output)
        if isinstance(data, dict):
            data = [data]
        enabled_flags = [bool(int(item.get("Enabled", 0))) for item in data]
        if enabled_flags and all(enabled_flags):
            return "Active", output
        if any(enabled_flags):
            return "Partial", output
        return "Disabled", output
    except Exception:
        return "Unknown", output


def check_updates():
    cmd = "(New-Object -ComObject Microsoft.Update.AutoUpdate).Settings.NotificationLevel"
    ok, output = _run_ps(cmd)
    if not ok or not output:
        return "Unknown"
    mapping = {
        "0": "Not Configured",
        "1": "Disabled",
        "2": "Notify Before Download",
        "3": "Notify Before Install",
        "4": "Auto-Update Enabled",
    }
    return mapping.get(output.strip(), f"Level {output.strip()}")


def run_health_check_once():
    """Run all three health audits once and persist snapshot to SQLite."""
    defender_status, defender_raw = check_defender()
    firewall_status, firewall_raw = check_firewall()
    updates_status = check_updates()

    database.insert_health(
        defender_status=defender_status,
        firewall_status=firewall_status,
        updates_status=updates_status,
        defender_raw=defender_raw,
        firewall_raw=firewall_raw,
    )
    print(
        f"[HealthChecker] Defender={defender_status} | Firewall={firewall_status} | Updates={updates_status}"
    )
    return {
        "defender_status": defender_status,
        "firewall_status": firewall_status,
        "updates_status": updates_status,
    }


def _health_worker(stop_event):
    while not stop_event.is_set():
        try:
            run_health_check_once()
        except Exception as exc:
            print(f"[HealthChecker] Audit cycle failed: {exc}")
        stop_event.wait(POLL_INTERVAL_SECONDS)


def start_health_checker(stop_event=None):
    """Start background daemon thread polling system security health every 30s."""
    evt = stop_event or threading.Event()
    t = threading.Thread(
        target=_health_worker,
        args=(evt,),
        name="SystemHealthChecker",
        daemon=True,
    )
    t.start()
    return t
