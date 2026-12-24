"""Central correlation and MITRE ATT&CK detection engine for SOC-Lite."""

from collections import defaultdict, deque
import os
import re
import sys
import threading
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import database


class DetectionEngine:
    """Singleton-style detection engine evaluating Windows and correlation telemetry."""

    MITRE_MAP = {
        "BRUTE_FORCE": "T1110.001",
        "FAILED_LOGON": "T1078",
        "POWERSHELL": "T1059.001",
        "LOG_CLEARED": "T1070.001",
        "SERVICE_TAMPER": "T1562.001",
        "USB_EXFIL": "T1052.001",
        "FILE_EXFIL": "T1052.001",
        "PROCESS_SPAWN": "T1059",
        "FILE_INTEGRITY": "T1565",
    }

    SECURITY_SERVICES = {
        "windefend": "Windows Defender",
        "windows defender antivirus service": "Windows Defender",
        "microsoft defender antivirus": "Windows Defender",
        "mpssvc": "Windows Firewall",
        "windows firewall": "Windows Firewall",
        "wscsvc": "Security Center",
        "security center": "Security Center",
        "eventlog": "Windows Event Log",
        "windows event log": "Windows Event Log",
        "sysmon": "Sysmon",
        "sysmon64": "Sysmon",
    }

    BRUTE_FORCE_WINDOW_SEC = 300
    BRUTE_FORCE_THRESHOLD = 5
    RECENT_HIGH_WINDOW_SEC = 120

    _BASE64_RE = re.compile(r"[A-Za-z0-9+/=]{40,}")
    _ENCODED_FLAG_RE = re.compile(r"(?:^|\s)-(?:encodedcommand|enc|e)\s+", re.IGNORECASE)

    def __init__(self):
        self._lock = threading.Lock()
        self.failed_logins = defaultdict(deque)
        self._recent_high_alerts = deque()

    def _record_high(self, now=None):
        ts = now if now is not None else time.time()
        self._recent_high_alerts.append(ts)
        cutoff = ts - self.RECENT_HIGH_WINDOW_SEC
        while self._recent_high_alerts and self._recent_high_alerts[0] < cutoff:
            self._recent_high_alerts.popleft()

    def _recent_high(self):
        now = time.time()
        cutoff = now - self.RECENT_HIGH_WINDOW_SEC
        while self._recent_high_alerts and self._recent_high_alerts[0] < cutoff:
            self._recent_high_alerts.popleft()
        return len(self._recent_high_alerts) > 0

    def _emit_alert(self, event_type, severity, description, raw_data="", mitre=""):
        if severity.upper() == "HIGH":
            with self._lock:
                self._record_high()
        row_id = database.insert_alert(
            event_type=event_type,
            severity=severity.upper(),
            description=description,
            raw_data=raw_data,
            mitre_technique=mitre,
        )
        print(f"[ALERT][{severity.upper()}][{mitre or '-'}] {event_type}: {description}")
        return row_id

    def handle_failed_login(
        self,
        username,
        ip_address="Unknown",
        raw_data="",
        source="Windows Security",
    ):
        """Track failed logins per username in a 300-second sliding window."""
        user_key = (username or "unknown").strip().lower()
        now = time.time()
        with self._lock:
            dq = self.failed_logins[user_key]
            cutoff = now - self.BRUTE_FORCE_WINDOW_SEC
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            attempt_count = len(dq)

        if attempt_count >= self.BRUTE_FORCE_THRESHOLD:
            return self._emit_alert(
                event_type="BRUTE_FORCE_ATTEMPT",
                severity="HIGH",
                description=(
                    f"Brute force attempt detected for user '{username}' from {ip_address} "
                    f"({attempt_count} failures within 5 min via {source})"
                ),
                raw_data=raw_data,
                mitre=self.MITRE_MAP["BRUTE_FORCE"],
            )

        return self._emit_alert(
            event_type="FAILED_LOGON",
            severity="LOW",
            description=(
                f"Failed login for user '{username}' from {ip_address} "
                f"(attempt {attempt_count}/{self.BRUTE_FORCE_THRESHOLD} via {source})"
            ),
            raw_data=raw_data,
            mitre=self.MITRE_MAP["FAILED_LOGON"],
        )

    def handle_powershell_event(self, script_block, computer="", pid="", raw_data=""):
        """Evaluate PowerShell script block or command line using tiered detection."""
        text = (script_block or "").strip()
        if not text:
            return None
        lower = text.lower()
        mitre = self.MITRE_MAP["POWERSHELL"]
        host_note = f" on {computer}" if computer else ""
        pid_note = f" (PID {pid})" if pid else ""

        # HIGH tier checks
        tamper_keywords = (
            "set-mppreference",
            "add-mppreference",
            "remove-mppreference",
            "disablerealtimemonitoring",
            "disableioavprotection",
        )
        if any(kw in lower for kw in tamper_keywords):
            return self._emit_alert(
                event_type="POWERSHELL_DEFENDER_TAMPER",
                severity="HIGH",
                description=f"PowerShell Defender tampering detected{host_note}{pid_note}",
                raw_data=raw_data or text,
                mitre=mitre,
            )

        if (
            "-encodedcommand" in lower
            or self._ENCODED_FLAG_RE.search(text)
            or self._BASE64_RE.search(text)
        ):
            return self._emit_alert(
                event_type="POWERSHELL_ENCODED",
                severity="HIGH",
                description=f"Encoded/obfuscated PowerShell execution detected{host_note}{pid_note}",
                raw_data=raw_data or text,
                mitre=mitre,
            )

        bypass_keywords = (
            "set-executionpolicy",
            "executionpolicy bypass",
            "executionpolicy unrestricted",
            "executionpolicy remotesigned",
            "-ep bypass",
        )
        if any(kw in lower for kw in bypass_keywords):
            return self._emit_alert(
                event_type="POWERSHELL_EXECUTION_BYPASS",
                severity="HIGH",
                description=f"PowerShell execution policy bypass detected{host_note}{pid_note}",
                raw_data=raw_data or text,
                mitre=mitre,
            )

        # MEDIUM tier checks
        medium_keywords = (
            "invoke-expression",
            "downloadstring",
            "downloadfile",
            "invoke-webrequest",
            "start-bitstransfer",
            "net.webclient",
            "vssadmin",
            "delete shadows",
            "shadowcopy",
        )
        has_medium = any(kw in lower for kw in medium_keywords)
        if not has_medium:
            if re.search(r"\b(iex|wget|curl)\b", lower):
                has_medium = True
            elif "remove-item" in lower and "-force" in lower:
                has_medium = True

        if has_medium:
            return self._emit_alert(
                event_type="SUSPICIOUS_POWERSHELL",
                severity="MEDIUM",
                description=f"Suspicious PowerShell script activity{host_note}{pid_note}",
                raw_data=raw_data or text,
                mitre=mitre,
            )

        return self._emit_alert(
            event_type="POWERSHELL_SCRIPT_BLOCK",
            severity="LOW",
            description=f"PowerShell script block logged{host_note}{pid_note}",
            raw_data=raw_data or text,
            mitre=mitre,
        )

    def handle_process_event(
        self,
        parent_name,
        child_name,
        pid,
        ppid,
        cmdline="",
        severity="HIGH",
        raw_data="",
    ):
        """Record suspicious parent-to-child process execution."""
        desc = (
            f"Suspicious process spawn: {parent_name} (PID {ppid}) -> "
            f"{child_name} (PID {pid})"
        )
        return self._emit_alert(
            event_type="SUSPICIOUS_PROCESS_SPAWN",
            severity=severity,
            description=desc,
            raw_data=raw_data or cmdline,
            mitre=self.MITRE_MAP["PROCESS_SPAWN"],
        )

    def handle_file_integrity_event(self, event_action, file_path, raw_data=""):
        """Evaluate file integrity modification/deletion events."""
        action_upper = (event_action or "MODIFIED").upper()
        if action_upper == "DELETED":
            score = 45
            severity = "MEDIUM"
        else:
            score = 25
            severity = "LOW"
        desc = f"Monitored file {action_upper.lower()} (risk score {score}): {file_path}"
        return self._emit_alert(
            event_type="FILE_INTEGRITY",
            severity=severity,
            description=desc,
            raw_data=raw_data or f"action={action_upper}; path={file_path}; score={score}",
            mitre=self.MITRE_MAP["FILE_INTEGRITY"],
        )

    def handle_usb_event(self, action, drive_letter, device_name="", raw_data=""):
        """Evaluate USB device insert/remove, escalating if recent HIGH alert exists."""
        act_upper = (action or "INSERT").upper()
        event_type = "USB_REMOVED" if act_upper == "REMOVE" else "USB_INSERTED"
        with self._lock:
            escalate = self._recent_high()

        severity = "HIGH" if escalate else "LOW"
        label = device_name or "Removable USB Storage"
        escalation_note = " [ESCALATED: recent HIGH threat within 120s]" if escalate else ""
        desc = f"USB device {act_upper.lower()} on {drive_letter} ({label}){escalation_note}"
        return self._emit_alert(
            event_type=event_type,
            severity=severity,
            description=desc,
            raw_data=raw_data,
            mitre=self.MITRE_MAP["USB_EXFIL"],
        )

    def handle_log_clear_event(
        self, log_name, user="", computer="", event_id="", raw_data=""
    ):
        """Record Windows audit or system log clearing."""
        actor = user or "Unknown"
        host = f" on {computer}" if computer else ""
        desc = f"Event log '{log_name}' cleared by {actor}{host} (Event ID {event_id})"
        return self._emit_alert(
            event_type="LOG_CLEARED",
            severity="HIGH",
            description=desc,
            raw_data=raw_data,
            mitre=self.MITRE_MAP["LOG_CLEARED"],
        )

    def handle_service_tampering(
        self,
        service_name,
        state="",
        startup_type="",
        event_id="",
        raw_data="",
    ):
        """Record security service tampering (stopped or disabled)."""
        svc_lower = (service_name or "").strip().lower()
        friendly = self.SECURITY_SERVICES.get(svc_lower, service_name)
        detail = state or startup_type or "modified"
        desc = f"Security service tampering: {friendly} ({service_name}) state={detail} (Event {event_id})"
        return self._emit_alert(
            event_type="SERVICE_TAMPERING",
            severity="HIGH",
            description=desc,
            raw_data=raw_data,
            mitre=self.MITRE_MAP["SERVICE_TAMPER"],
        )


engine = DetectionEngine()
