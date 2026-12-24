"""Bearer-authenticated HTTP log receiver, Linux brute-force tracker, and DB persister."""

from collections import defaultdict, deque
from datetime import datetime
import hmac
import os
import re
import sys
import threading
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import database


class _BFTracker:
    """Server-side sliding-window brute-force tracker for Linux auth failures."""

    def __init__(self, window_seconds=300, threshold=5):
        self.window_seconds = window_seconds
        self.threshold = threshold
        self._attempts = defaultdict(deque)
        self._lock = threading.Lock()

    def check_and_record(self, key):
        now = time.time()
        with self._lock:
            dq = self._attempts[key]
            cutoff = now - self.window_seconds
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            return len(dq)


_bf_tracker = _BFTracker(window_seconds=300, threshold=5)

_SSH_USER_IP_RE = re.compile(
    r"for (?:invalid user )?([^\s]+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})",
    re.IGNORECASE,
)
_PAM_USER_RE = re.compile(r"user=([^\s;]+)", re.IGNORECASE)
_PAM_RHOST_RE = re.compile(r"rhost=([^\s;]+)", re.IGNORECASE)


def get_expected_token():
    """Return configured SOC_AGENT_TOKEN from environment or machine config (never hardcoded)."""
    env_tok = os.environ.get("SOC_AGENT_TOKEN", "").strip()
    if env_tok:
        return env_tok
    cfg = database.load_machine_config()
    cfg_tok = str(cfg.get("soc_agent_token", "") or "").strip()
    if cfg_tok and not cfg_tok.startswith("<"):
        return cfg_tok
    return ""


def verify_bearer_token(auth_header):
    """Fail-closed Bearer token verification using constant-time comparison."""
    expected = get_expected_token()
    if not expected:
        return False, "SOC_AGENT_TOKEN is not configured on server (fail-closed)"

    if not auth_header or not auth_header.startswith("Bearer "):
        return False, "Missing or malformed Authorization Bearer header"

    provided = auth_header[7:].strip()
    if not provided or not hmac.compare_digest(provided, expected):
        return False, "Invalid agent bearer token"

    return True, ""


def is_ip_allowed(remote_addr):
    """Optionally restrict agent ingestion to configured allowed_agent_ips."""
    cfg = database.load_machine_config()
    allowed = cfg.get("allowed_agent_ips") or []
    if not allowed:
        return True
    return remote_addr in allowed


def _extract_user_and_ip(event):
    user = str(event.get("username") or event.get("user") or "").strip()
    ip = str(event.get("source_ip") or event.get("ip") or "").strip()
    text = f"{event.get('message', '')} {event.get('raw', '')}"

    if not user or not ip:
        match = _SSH_USER_IP_RE.search(text)
        if match:
            user = user or match.group(1)
            ip = ip or match.group(2)

    if not user:
        m_u = _PAM_USER_RE.search(text)
        if m_u:
            user = m_u.group(1)
    if not ip:
        m_r = _PAM_RHOST_RE.search(text)
        if m_r:
            ip = m_r.group(1)

    return user or "unknown", ip or "unknown"


def process_linux_payload(payload):
    """Validate and persist a batch of Linux telemetry events into linux_events and alerts."""
    if not isinstance(payload, dict):
        return False, {"error": "JSON object payload expected"}, 400

    events = payload.get("events")
    if not isinstance(events, list):
        return False, {"error": "'events' list is required"}, 400

    default_host = str(payload.get("agent_hostname") or "linux-host").strip()
    received_at = datetime.now().isoformat(timespec="seconds")

    accepted = 0
    upgraded_bf = 0

    for evt in events:
        if not isinstance(evt, dict):
            continue

        hostname = str(evt.get("hostname") or default_host).strip()
        timestamp = str(evt.get("timestamp") or received_at).strip()
        service = str(evt.get("service") or "syslog").strip()
        pid = str(evt.get("pid") or "").strip()
        source_file = str(evt.get("source_file") or "").strip()
        event_type = str(evt.get("event_type") or "LINUX_EVENT").strip().upper()
        severity = str(evt.get("severity") or "LOW").strip().upper()
        message = str(evt.get("message") or evt.get("raw") or "").strip()
        mitre = str(evt.get("mitre_technique") or "").strip()
        raw = str(evt.get("raw") or message).strip()

        if event_type in ("SSH_FAILED_LOGIN", "SUDO_FAILED", "SSH_INVALID_USER"):
            user, ip = _extract_user_and_ip(evt)
            bf_key = f"{user}@{ip}@{hostname}"
            count = _bf_tracker.check_and_record(bf_key)
            if count >= 5:
                event_type = "SSH_BRUTE_FORCE"
                severity = "HIGH"
                mitre = "T1110.001"
                upgraded_bf += 1

        database.insert_linux_event(
            timestamp=timestamp,
            received_at=received_at,
            hostname=hostname,
            service=service,
            pid=pid,
            source_file=source_file,
            event_type=event_type,
            severity=severity,
            message=message,
            mitre_technique=mitre,
            raw=raw,
        )

        database.insert_alert(
            event_type=event_type,
            severity=severity,
            description=f"[Linux:{hostname}] ({service}) {message[:220]}",
            raw_data=raw,
            mitre_technique=mitre,
            timestamp=timestamp,
        )
        accepted += 1

    print(
        f"[LinuxReceiver] Accepted {accepted} event(s) from {default_host} "
        f"(brute_force_escalations={upgraded_bf})"
    )
    return (
        True,
        {
            "status": "ok",
            "agent_hostname": default_host,
            "accepted": accepted,
            "brute_force_escalations": upgraded_bf,
        },
        200,
    )
