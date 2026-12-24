#!/usr/bin/env python3
"""Standalone Ubuntu/Linux SOC-Lite telemetry agent.

Tails syslog files (/var/log/auth.log, /var/log/syslog, /var/log/kern.log,
/var/log/dpkg.log) and streams systemd journald events, filters security events
using 22 detection rules, tracks local brute-force attempts, and sends batched
JSON over HTTPS/HTTP with Bearer token authentication and retry logic.
"""

import argparse
from collections import defaultdict, deque
from datetime import datetime
import json
import os
import queue
import re
import signal
import socket
import subprocess
import sys
import threading
import time

import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

AGENT_VERSION = "1.0.0"

SYSLOG_BSD_RE = re.compile(
    r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$"
)
SYSLOG_ISO_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?)\s+(\S+)\s+([^\s\[:]+)(?:\[(\d+)\])?:\s*(.*)$"
)

DEFAULT_LOG_FILES = [
    "/var/log/auth.log",
    "/var/log/syslog",
    "/var/log/kern.log",
    "/var/log/dpkg.log",
]

# 22 Linux security detection rules: (name, regex, event_type, severity, mitre)
DETECTION_RULES = [
    ("SSH Failed Password", re.compile(r"Failed password for", re.I), "SSH_FAILED_LOGIN", "MEDIUM", "T1110.001"),
    ("SSH Invalid User", re.compile(r"Invalid user \S+ from", re.I), "SSH_INVALID_USER", "MEDIUM", "T1110.001"),
    ("SSH Root Login", re.compile(r"Accepted (?:password|publickey) for root\b", re.I), "SSH_ROOT_LOGIN", "HIGH", "T1078"),
    ("SSH Scan / Preauth Disconnect", re.compile(r"(?:maximum authentication attempts exceeded|Connection closed by .* \[preauth\]|Did not receive identification string)", re.I), "SSH_SCAN_PROBE", "MEDIUM", "T1110"),
    ("SSH Login Success", re.compile(r"Accepted (?:password|publickey) for (?!root\b)\S+", re.I), "SSH_LOGIN_SUCCESS", "LOW", "T1078"),
    ("SU to Root", re.compile(r"\bsu\b.*(?:session opened for user root|to root)", re.I), "SU_TO_ROOT", "HIGH", "T1548.003"),
    ("Sudo Root Execution", re.compile(r"\bsudo\b.*USER=root.*COMMAND=", re.I), "SUDO_ROOT_EXEC", "MEDIUM", "T1548.003"),
    ("Sudo Authentication Failure", re.compile(r"\bsudo\b.*(?:authentication failure|user NOT in sudoers|incorrect password attempts)", re.I), "SUDO_FAILED", "HIGH", "T1548.003"),
    ("User Account Created", re.compile(r"\b(?:useradd|adduser)\b.*new user", re.I), "USER_CREATED", "HIGH", "T1136.001"),
    ("User Account Deleted", re.compile(r"\b(?:userdel|deluser)\b.*delete user", re.I), "USER_DELETED", "MEDIUM", "T1531"),
    ("Password Modified", re.compile(r"\bpasswd\b.*password changed", re.I), "PASSWORD_CHANGED", "MEDIUM", "T1098"),
    ("Group Membership Modified", re.compile(r"\b(?:usermod|gpasswd)\b.*(?:added|group)", re.I), "GROUP_MODIFIED", "HIGH", "T1098"),
    ("Cron Job Activity", re.compile(r"(?:\bCRON\b.*CMD\s*\(|\bcrontab\b.*(?:REPLACE|EDIT))", re.I), "CRON_MODIFIED", "MEDIUM", "T1053.003"),
    ("Netcat / Socat Reverse Shell Tool", re.compile(r"\b(?:nc|ncat|socat)\b.*(?:-e\b|-c\b|EXEC:|TCP:)", re.I), "REVERSE_SHELL_TOOL", "HIGH", "T1059.004"),
    ("Remote Payload Pipe to Shell", re.compile(r"(?:wget|curl)\b.*\|\s*(?:sh|bash|dash|python)", re.I), "REMOTE_EXEC_PIPE", "HIGH", "T1059.004"),
    ("SUID Permission Set", re.compile(r"\bchmod\b\s+(?:\+s|[2467][0-7]{3})\b", re.I), "SUID_MODIFIED", "HIGH", "T1548.001"),
    ("Shadow Password File Access", re.compile(r"/etc/shadow\b", re.I), "SHADOW_ACCESS", "HIGH", "T1003.008"),
    ("Host Firewall Tampering", re.compile(r"(?:\bufw\s+(?:disable|reset|delete)\b|\biptables\s+-F\b)", re.I), "FIREWALL_TAMPER", "HIGH", "T1562.004"),
    ("Security Service Stopped", re.compile(r"\bsystemctl\s+(?:stop|disable)\s+(?:ufw|ssh|sshd|rsyslog|auditd|fail2ban|apparmor)\b", re.I), "SERVICE_STOPPED", "HIGH", "T1562.001"),
    ("Package Installed (dpkg)", re.compile(r"\bstatus installed\b", re.I), "PACKAGE_INSTALL", "LOW", "T1072"),
    ("Kernel OOM Killer", re.compile(r"(?:Out of memory: Killed process|oom-killer)", re.I), "KERNEL_OOM", "MEDIUM", "T1499"),
    ("Kernel Segfault", re.compile(r"\bsegfault at\b", re.I), "KERNEL_SEGFAULT", "MEDIUM", "T1068"),
]

_SSH_USER_IP_RE = re.compile(
    r"for (?:invalid user )?([^\s]+)\s+from\s+(\d{1,3}(?:\.\d{1,3}){3})",
    re.I,
)


def parse_syslog_line(line, default_host, source_file):
    """Parse BSD syslog or RFC 5424 line into normalized fields."""
    line = line.rstrip("\r\n")
    if not line.strip():
        return None

    m_iso = SYSLOG_ISO_RE.match(line)
    if m_iso:
        return {
            "timestamp": m_iso.group(1),
            "hostname": m_iso.group(2) or default_host,
            "service": m_iso.group(3),
            "pid": m_iso.group(4) or "",
            "message": m_iso.group(5),
            "source_file": source_file,
            "raw": line,
        }

    m_bsd = SYSLOG_BSD_RE.match(line)
    if m_bsd:
        raw_ts = m_bsd.group(1)
        try:
            parsed = datetime.strptime(f"{datetime.now().year} {raw_ts}", "%Y %b %d %H:%M:%S")
            iso_ts = parsed.isoformat(timespec="seconds")
        except ValueError:
            iso_ts = datetime.now().isoformat(timespec="seconds")
        return {
            "timestamp": iso_ts,
            "hostname": m_bsd.group(2) or default_host,
            "service": m_bsd.group(3),
            "pid": m_bsd.group(4) or "",
            "message": m_bsd.group(5),
            "source_file": source_file,
            "raw": line,
        }

    return {
        "timestamp": datetime.now().isoformat(timespec="seconds"),
        "hostname": default_host,
        "service": os.path.basename(source_file),
        "pid": "",
        "message": line,
        "source_file": source_file,
        "raw": line,
    }


class BruteForceTracker:
    """Agent-side 300-second sliding-window brute-force detector."""

    def __init__(self, window_sec=300, threshold=5):
        self.window_sec = window_sec
        self.threshold = threshold
        self._buckets = defaultdict(deque)
        self._lock = threading.Lock()

    def record_and_check(self, key):
        now = time.time()
        with self._lock:
            dq = self._buckets[key]
            cutoff = now - self.window_sec
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            return len(dq) >= self.threshold


def evaluate_record(parsed, bf_tracker):
    """Apply the 22 detection rules and brute-force check to a parsed log entry."""
    text = f"{parsed['service']} {parsed['message']}"
    for _, pattern, event_type, severity, mitre in DETECTION_RULES:
        if pattern.search(text):
            if event_type in ("SSH_FAILED_LOGIN", "SSH_INVALID_USER"):
                m = _SSH_USER_IP_RE.search(parsed["message"])
                key = f"{m.group(1)}@{m.group(2)}" if m else parsed["hostname"]
                if bf_tracker.record_and_check(key):
                    event_type = "SSH_BRUTE_FORCE"
                    severity = "HIGH"
                    mitre = "T1110.001"
            return {
                "timestamp": parsed["timestamp"],
                "hostname": parsed["hostname"],
                "service": parsed["service"],
                "pid": parsed["pid"],
                "source_file": parsed["source_file"],
                "event_type": event_type,
                "severity": severity,
                "message": parsed["message"],
                "mitre_technique": mitre,
                "raw": parsed["raw"],
            }
    return None


class EventSender:
    """Batched HTTP sender with bounded queue and urllib3 Retry."""

    def __init__(self, server_url, token, hostname, flush_interval=5.0, batch_size=50, dry_run=False):
        self.endpoint = server_url.rstrip("/") + "/api/linux/logs"
        self.token = token
        self.hostname = hostname
        self.flush_interval = flush_interval
        self.batch_size = batch_size
        self.dry_run = dry_run
        self.queue = queue.Queue(maxsize=5000)

        self.session = requests.Session()
        retry = Retry(
            total=3,
            backoff_factor=1.0,
            status_forcelist=[429, 500, 502, 503, 504],
            allowed_methods=["POST"],
        )
        adapter = HTTPAdapter(max_retries=retry)
        self.session.mount("http://", adapter)
        self.session.mount("https://", adapter)
        self.session.headers.update(
            {
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            }
        )

    def enqueue(self, event):
        try:
            self.queue.put_nowait(event)
        except queue.Full:
            try:
                self.queue.get_nowait()
                self.queue.put_nowait(event)
            except queue.Empty:
                pass

    def flush_once(self):
        batch = []
        while len(batch) < self.batch_size:
            try:
                batch.append(self.queue.get_nowait())
            except queue.Empty:
                break
        if not batch:
            return

        payload = {
            "agent_hostname": self.hostname,
            "agent_version": AGENT_VERSION,
            "events": batch,
        }
        if self.dry_run:
            print(f"[DRY-RUN] Would send {len(batch)} event(s): {json.dumps(payload)[:300]}")
            return

        try:
            resp = self.session.post(self.endpoint, json=payload, timeout=10)
            if resp.status_code != 200:
                print(
                    f"[Sender] Server returned HTTP {resp.status_code}: {resp.text[:200]}",
                    file=sys.stderr,
                )
        except Exception as exc:
            print(f"[Sender] Failed to send batch ({len(batch)} events): {exc}", file=sys.stderr)

    def run(self, stop_event):
        while not stop_event.is_set():
            stop_event.wait(self.flush_interval)
            self.flush_once()
        self.flush_once()


class LogTailer(threading.Thread):
    """Tail a Linux log file with inode-based log rotation detection."""

    def __init__(self, path, hostname, bf_tracker, sender, stop_event):
        super().__init__(daemon=True, name=f"Tailer-{os.path.basename(path)}")
        self.path = path
        self.hostname = hostname
        self.bf_tracker = bf_tracker
        self.sender = sender
        self.stop_event = stop_event

    def run(self):
        fh = None
        current_inode = None

        while not self.stop_event.is_set():
            if not os.path.exists(self.path):
                time.sleep(2.0)
                continue

            try:
                stat = os.stat(self.path)
                if fh is None or stat.st_ino != current_inode:
                    if fh is not None:
                        fh.close()
                    fh = open(self.path, "r", encoding="utf-8", errors="replace")
                    if current_inode is None:
                        fh.seek(0, os.SEEK_END)
                    current_inode = stat.st_ino
                    print(f"[LogTailer] Watching {self.path} (inode={current_inode})")

                line = fh.readline()
                if not line:
                    if stat.st_size < fh.tell():
                        fh.seek(0)
                    time.sleep(0.5)
                    continue

                parsed = parse_syslog_line(line, self.hostname, self.path)
                if parsed:
                    evt = evaluate_record(parsed, self.bf_tracker)
                    if evt:
                        self.sender.enqueue(evt)
            except PermissionError:
                print(f"[LogTailer] Permission denied reading {self.path} (run with sudo)", file=sys.stderr)
                time.sleep(10.0)
            except Exception as exc:
                print(f"[LogTailer] Error on {self.path}: {exc}", file=sys.stderr)
                time.sleep(2.0)

        if fh is not None:
            fh.close()


class JournalStreamer(threading.Thread):
    """Stream systemd journald entries via journalctl -f -o json."""

    def __init__(self, hostname, bf_tracker, sender, stop_event):
        super().__init__(daemon=True, name="JournalStreamer")
        self.hostname = hostname
        self.bf_tracker = bf_tracker
        self.sender = sender
        self.stop_event = stop_event

    def run(self):
        try:
            proc = subprocess.Popen(
                ["journalctl", "-f", "-n", "0", "-o", "json", "--no-pager"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except FileNotFoundError:
            print("[JournalStreamer] journalctl not found; skipping journald stream.")
            return
        except Exception as exc:
            print(f"[JournalStreamer] Failed to start journalctl: {exc}", file=sys.stderr)
            return

        print("[JournalStreamer] Streaming systemd journald events.")
        try:
            while not self.stop_event.is_set() and proc.stdout:
                line = proc.stdout.readline()
                if not line:
                    if proc.poll() is not None:
                        break
                    time.sleep(0.2)
                    continue
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    continue

                msg = str(entry.get("MESSAGE") or "")
                if not msg:
                    continue
                parsed = {
                    "timestamp": datetime.now().isoformat(timespec="seconds"),
                    "hostname": str(entry.get("_HOSTNAME") or self.hostname),
                    "service": str(entry.get("SYSLOG_IDENTIFIER") or entry.get("_COMM") or "systemd"),
                    "pid": str(entry.get("_PID") or ""),
                    "message": msg,
                    "source_file": "journalctl",
                    "raw": line.strip(),
                }
                evt = evaluate_record(parsed, self.bf_tracker)
                if evt:
                    self.sender.enqueue(evt)
        finally:
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except Exception:
                pass


def main():
    parser = argparse.ArgumentParser(description="SOC-Lite Remote Linux Telemetry Agent")
    parser.add_argument("--server", required=True, help="SOC-Lite server URL, e.g. http://192.168.1.50:5000")
    parser.add_argument(
        "--token",
        default=os.environ.get("SOC_AGENT_TOKEN", ""),
        help="Bearer token matching server SOC_AGENT_TOKEN (or set SOC_AGENT_TOKEN env var)",
    )
    parser.add_argument("--interval", type=float, default=5.0, help="Batch flush interval in seconds")
    parser.add_argument("--no-journal", action="store_true", help="Disable journalctl streaming")
    parser.add_argument("--dry-run", action="store_true", help="Print events instead of POSTing")
    args = parser.parse_args()

    if not args.token and not args.dry_run:
        print("ERROR: Bearer token is required via --token or SOC_AGENT_TOKEN.", file=sys.stderr)
        sys.exit(2)

    hostname = socket.gethostname()
    stop_event = threading.Event()
    bf_tracker = BruteForceTracker()
    sender = EventSender(
        server_url=args.server,
        token=args.token,
        hostname=hostname,
        flush_interval=args.interval,
        dry_run=args.dry_run,
    )

    def _handle_sig(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    for path in DEFAULT_LOG_FILES:
        LogTailer(path, hostname, bf_tracker, sender, stop_event).start()

    if not args.no_journal:
        JournalStreamer(hostname, bf_tracker, sender, stop_event).start()

    print(f"[SOC-Agent] Running on {hostname} -> {args.server} (interval={args.interval}s)")
    sender.run(stop_event)


if __name__ == "__main__":
    main()
