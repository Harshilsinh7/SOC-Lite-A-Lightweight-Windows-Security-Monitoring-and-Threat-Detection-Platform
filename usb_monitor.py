"""WMI USB device monitor and Watchdog USB file exfiltration tracker for SOC-Lite."""

from collections import deque
from datetime import datetime
import getpass
import hashlib
import os
import socket
import sys
import threading
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import database
from engine.detection_engine import engine
from monitors.file_monitor import UNMATCHED_SOURCE_LABEL, correlate_source_from_index

try:
    import pythoncom
    import wmi
    _WMI_AVAILABLE = True
    _WMI_IMPORT_ERR = None
except (ImportError, Exception) as exc:
    pythoncom = None
    wmi = None
    _WMI_AVAILABLE = False
    _WMI_IMPORT_ERR = exc

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    _WATCHDOG_AVAILABLE = True
except (ImportError, Exception):
    FileSystemEventHandler = object
    Observer = None
    _WATCHDOG_AVAILABLE = False

# --- Configurable USB Severity Rules ---
ROUTINE_EXTS = {".txt", ".jpg", ".png", ".mp4"}
SENSITIVE_EXTS = {".xlsx", ".xls", ".csv", ".pdf", ".docx", ".pptx", ".sql", ".db", ".json"}
SENSITIVE_KEYWORDS = (
    "financial",
    "transaction",
    "expense",
    "salary",
    "payroll",
    "invoice",
    "report",
    "confidential",
    "password",
    "backup",
)
ARCHIVE_OR_SCRIPT_EXTS = {".zip", ".rar", ".7z", ".ps1", ".bat", ".exe"}
BUSINESS_HOURS = (9, 19)  # 09:00 - 19:00 local time
APPROVED_USB_SERIALS = []  # Add approved USB serial numbers (or set approved_usb_serials in soc_config.json)
SCRIPTED_PROCESSES = {"powershell.exe", "cmd.exe", "robocopy.exe"}

MAX_HASH_BYTES = 52_428_800  # 50 MB
BURST_WINDOW_SEC = 60
ROUTINE_BURST_THRESHOLD = 5
SENSITIVE_BURST_THRESHOLD = 3
SETTLE_MAX_WAIT_SEC = 3.0
SETTLE_POLL_SEC = 0.25
COPY_BURST_WINDOW_SEC = 2.0


def _get_approved_serials():
    """Return lowercase set of approved USB serials from module setting and soc_config.json."""
    serials = list(APPROVED_USB_SERIALS)
    cfg = database.load_machine_config()
    cfg_serials = cfg.get("approved_usb_serials") or []
    if isinstance(cfg_serials, list):
        serials.extend(cfg_serials)
    return {str(s).strip().lower() for s in serials if str(s).strip()}


def classify_file_category(file_name, ext):
    """Return base (category, rule, base_score, matched_keywords) for a file transfer."""
    lower_name = (file_name or "").lower()
    ext_lower = (ext or "").lower()
    matched_kws = [kw for kw in SENSITIVE_KEYWORDS if kw in lower_name]

    if ext_lower in ARCHIVE_OR_SCRIPT_EXTS:
        rule = "ARCHIVE_TO_USB" if ext_lower in {".zip", ".rar", ".7z"} else "EXECUTABLE_TO_USB"
        return "archive_or_script", rule, 6, matched_kws

    if ext_lower in SENSITIVE_EXTS or (matched_kws and ext_lower not in ROUTINE_EXTS):
        rule = "SENSITIVE_DOC_TO_USB" if ext_lower in SENSITIVE_EXTS else "SENSITIVE_KEYWORD_TO_USB"
        return "sensitive", rule, 5, matched_kws

    return "routine", "USB_FILE_TRANSFER", 2, matched_kws


def evaluate_usb_transfer_risk(
    file_name,
    ext,
    serial_number="",
    now_dt=None,
    writer_process="",
    routine_count_60s=0,
    sensitive_count_60s=0,
    archive_or_script_count_60s=0,
    approved_serials=None,
):
    """Compute context-aware (severity, rule, risk_score, risk_reason) for a USB transfer."""
    dt = now_dt or datetime.now()
    time_str = dt.strftime("%H:%M")
    is_business_hours = BUSINESS_HOURS[0] <= dt.hour < BUSINESS_HOURS[1]
    after_hours = not is_business_hours

    approved_set = (
        {str(s).strip().lower() for s in approved_serials if str(s).strip()}
        if approved_serials is not None
        else _get_approved_serials()
    )
    serial_clean = (serial_number or "").strip()
    is_approved_usb = bool(serial_clean and serial_clean.lower() in approved_set)
    unapproved_usb = not is_approved_usb

    category, rule, base_score, matched_kws = classify_file_category(file_name, ext)
    ext_label = (ext or "").lower() or "file"
    proc_clean = (writer_process or "").strip().lower()
    has_scripted_proc = proc_clean in SCRIPTED_PROCESSES

    if category == "routine":
        if routine_count_60s >= ROUTINE_BURST_THRESHOLD:
            severity = "MEDIUM"
            risk_score = 4
            headline = f"Routine burst ({routine_count_60s} files in 60s)"
        else:
            severity = "LOW"
            risk_score = base_score
            headline = f"Routine {ext_label} file"

        info_notes = []
        if after_hours:
            info_notes.append(f"after-hours ({time_str})")
        if unapproved_usb:
            info_notes.append("unapproved USB")
        risk_reason = f"{headline} (info: {', '.join(info_notes)})" if info_notes else headline
        return severity, rule, risk_score, risk_reason

    if category == "sensitive":
        kw_note = f" ({', '.join(matched_kws)})" if matched_kws else ""
        reasons = [f"Sensitive {ext_label}{kw_note}" if ext_label in SENSITIVE_EXTS else f"Sensitive keyword{kw_note}"]
        sensitive_burst = sensitive_count_60s >= SENSITIVE_BURST_THRESHOLD
        has_archive_or_script = archive_or_script_count_60s >= 1

        if sensitive_burst and (has_archive_or_script or has_scripted_proc):
            severity = "CRITICAL"
            score = 9
            reasons.append(f"burst ({sensitive_count_60s} sensitive files in 60s)")
            if has_archive_or_script:
                reasons.append("archive/script extension in 60s")
            if has_scripted_proc:
                reasons.append(f"scripted process ({writer_process})")
            if after_hours:
                reasons.append(f"after-hours ({time_str})")
                score = 10
            if unapproved_usb:
                reasons.append("unapproved USB")
                score = 10
            return severity, rule, min(10, score), " + ".join(reasons)

        if sensitive_burst or after_hours or unapproved_usb:
            severity = "HIGH"
            factors = 0
            if sensitive_burst:
                reasons.append(f"burst ({sensitive_count_60s} files in 60s)")
                factors += 1
            if after_hours:
                reasons.append(f"after-hours ({time_str})")
                factors += 1
            if unapproved_usb:
                reasons.append("unapproved USB")
                factors += 1
            risk_score = 7 if factors == 1 else 8
            return severity, rule, risk_score, " + ".join(reasons)

        reasons.append("business hours, approved USB")
        return "MEDIUM", rule, base_score, " + ".join(reasons)

    # category == "archive_or_script"
    reasons = [f"Archive/script {ext_label}"]
    sensitive_burst = sensitive_count_60s >= SENSITIVE_BURST_THRESHOLD
    if sensitive_burst:
        severity = "CRITICAL"
        score = 9
        reasons.append(f"sensitive burst ({sensitive_count_60s} sensitive files in 60s)")
        if has_scripted_proc:
            reasons.append(f"scripted process ({writer_process})")
            score = 10
        if after_hours:
            reasons.append(f"after-hours ({time_str})")
            score = 10
        if unapproved_usb:
            reasons.append("unapproved USB")
            score = 10
        return severity, rule, min(10, score), " + ".join(reasons)

    is_script = ext_label in {".ps1", ".bat", ".exe"}
    if is_script and (after_hours or unapproved_usb):
        if after_hours:
            reasons.append(f"after-hours ({time_str})")
        if unapproved_usb:
            reasons.append("unapproved USB")
        risk_score = 8 if (after_hours and unapproved_usb) else 7
        return "HIGH", rule, risk_score, " + ".join(reasons)

    if after_hours:
        reasons.append(f"after-hours ({time_str})")
    if unapproved_usb:
        reasons.append("unapproved USB")
    return "MEDIUM", rule, base_score, " + ".join(reasons)


def _compute_sha256(file_path):
    """Compute SHA-256 hash for files up to 50 MB."""
    try:
        size = os.path.getsize(file_path)
        if size > MAX_HASH_BYTES:
            return "SKIPPED_GT_50MB", size
        h = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return h.hexdigest(), size
    except OSError:
        return "", 0


def _settle_and_hash(file_path, max_wait=SETTLE_MAX_WAIT_SEC, poll_interval=SETTLE_POLL_SEC):
    """Wait briefly until file size stops changing and handle is readable before hashing."""
    deadline = time.monotonic() + max_wait
    prev_size = None
    stable_checks = 0
    zero_checks = 0

    while True:
        time.sleep(poll_interval)
        now = time.monotonic()
        try:
            cur_size = os.path.getsize(file_path)
            with open(file_path, "rb"):
                pass
            readable = True
        except OSError:
            cur_size = None
            readable = False

        if readable and cur_size is not None:
            if cur_size == 0:
                zero_checks += 1
                if zero_checks >= 4 or now >= deadline:
                    break
            else:
                if cur_size == prev_size:
                    stable_checks += 1
                    if stable_checks >= 2 or now >= deadline:
                        break
                else:
                    prev_size = cur_size
                    stable_checks = 1

        if now >= deadline:
            break

    return _compute_sha256(file_path)


class USBFileTransferHandler(FileSystemEventHandler):
    """Watchdog handler recording settled USB file transfers with context-aware scoring."""

    def __init__(self, drive_letter, device_name="Removable USB Drive", serial_number=""):
        super().__init__()
        self.drive_letter = drive_letter
        self.device_name = device_name
        self.serial_number = serial_number
        self.username = getpass.getuser()
        self._lock = threading.Lock()
        self._routine_window = deque()
        self._sensitive_window = deque()
        self._archive_script_window = deque()
        self._pending_copies = {}
        self._recent_copy_bursts = {}
        self._dedup = {}

    def _is_ignored_path(self, norm):
        lower_norm = norm.lower()
        return "system volume information" in lower_norm or "$recycle.bin" in lower_norm

    def _prune_and_record_windows(self, category, now_ts):
        cutoff = now_ts - BURST_WINDOW_SEC
        for dq in (self._routine_window, self._sensitive_window, self._archive_script_window):
            while dq and dq[0] < cutoff:
                dq.popleft()
        if category == "routine":
            self._routine_window.append(now_ts)
        elif category == "sensitive":
            self._sensitive_window.append(now_ts)
        elif category == "archive_or_script":
            self._archive_script_window.append(now_ts)
        return (
            len(self._routine_window),
            len(self._sensitive_window),
            len(self._archive_script_window),
        )

    def _persist_transfer(
        self,
        operation,
        norm,
        file_size,
        sha256_hash,
        usb_move_src="",
        now_dt=None,
        writer_process="",
    ):
        file_name = os.path.basename(norm)
        _, ext = os.path.splitext(file_name)
        ext = ext.lower()

        if operation == "DELETE":
            severity, rule, risk_score, risk_reason = (
                "LOW",
                "USB_FILE_TRANSFER",
                1,
                "File deleted on USB",
            )
            source_path, match_method = UNMATCHED_SOURCE_LABEL, "unmatched"
        else:
            category, _, _, _ = classify_file_category(file_name, ext)
            now_ts = time.time()
            with self._lock:
                r_cnt, s_cnt, a_cnt = self._prune_and_record_windows(category, now_ts)

            severity, rule, risk_score, risk_reason = evaluate_usb_transfer_risk(
                file_name=file_name,
                ext=ext,
                serial_number=self.serial_number,
                now_dt=now_dt,
                writer_process=writer_process,
                routine_count_60s=r_cnt,
                sensitive_count_60s=s_cnt,
                archive_or_script_count_60s=a_cnt,
            )
            source_path, match_method = correlate_source_from_index(sha256_hash, file_name)

        extra_src = f"; usb_move_src={usb_move_src}" if usb_move_src else ""
        raw_info = (
            f"op={operation}; drive={self.drive_letter}; device={self.device_name}; "
            f"serial={self.serial_number or 'Unknown'}; "
            f"src={source_path}; dst={norm}; match={match_method}; "
            f"score={risk_score}/10; reason={risk_reason}; "
            f"size={file_size}; sha256={sha256_hash}; rule={rule}{extra_src}"
        )

        database.insert_file_transfer(
            username=self.username,
            source_path=source_path,
            destination_path=norm,
            file_name=file_name,
            file_extension=ext,
            file_size_bytes=file_size,
            operation=operation,
            usb_device=self.device_name,
            drive_letter=self.drive_letter,
            sha256_hash=sha256_hash,
            severity=severity,
            detection_rule=rule,
            raw_data=raw_info,
            source_match_method=match_method,
            risk_score=risk_score,
            risk_reason=risk_reason,
        )

        if severity in ("MEDIUM", "HIGH", "CRITICAL"):
            database.insert_alert(
                event_type=rule,
                severity=severity,
                description=(
                    f"USB file transfer ({rule}, {operation}, {risk_score}/10): "
                    f"{source_path} -> {norm} [{risk_reason}; correlated via {match_method}]"
                ),
                raw_data=raw_info,
                mitre_technique=engine.MITRE_MAP["USB_EXFIL"],
                source_path=source_path,
                destination_path=norm,
                source_match_method=match_method,
                risk_score=risk_score,
                risk_reason=risk_reason,
            )
        print(
            f"[USBMonitor][{severity}][{risk_score}/10] {rule}: {operation} {source_path} -> {norm} "
            f"({file_size} bytes, match={match_method}, sha256={sha256_hash[:12] or '-'}) | {risk_reason}"
        )

    def _settle_worker(self, operation, norm, key, usb_move_src=""):
        try:
            sha256_hash, file_size = _settle_and_hash(norm)
            if not os.path.exists(norm):
                return
            self._persist_transfer(
                operation=operation,
                norm=norm,
                file_size=file_size,
                sha256_hash=sha256_hash,
                usb_move_src=usb_move_src,
            )
        finally:
            if operation == "COPY":
                now = time.monotonic()
                with self._lock:
                    meta = self._pending_copies.pop(key, None)
                    first_seen = meta["first_seen"] if meta else now
                    last_seen = meta["last_seen"] if meta else now
                    self._recent_copy_bursts[key] = (first_seen, last_seen)
                    stale = [
                        k for k, (fs, _) in self._recent_copy_bursts.items() if now - fs > 30.0
                    ]
                    for k in stale:
                        self._recent_copy_bursts.pop(k, None)

    def on_created(self, event):
        if event.is_directory:
            return
        norm = os.path.normpath(event.src_path)
        if self._is_ignored_path(norm):
            return
        key = os.path.normcase(norm)
        now = time.monotonic()
        with self._lock:
            if key in self._pending_copies:
                self._pending_copies[key]["last_seen"] = now
                return
            self._pending_copies[key] = {"first_seen": now, "last_seen": now}

        t = threading.Thread(
            target=self._settle_worker,
            args=("COPY", norm, key, ""),
            daemon=True,
        )
        t.start()

    def on_modified(self, event):
        if event.is_directory:
            return
        norm = os.path.normpath(event.src_path)
        if self._is_ignored_path(norm):
            return
        key = os.path.normcase(norm)
        now = time.monotonic()
        with self._lock:
            if key in self._pending_copies:
                self._pending_copies[key]["last_seen"] = now
                return
            burst = self._recent_copy_bursts.get(key)
            if burst is not None:
                first_seen, last_seen = burst
                if (now - first_seen) <= COPY_BURST_WINDOW_SEC or (now - last_seen) <= 1.0:
                    return
            last_mod = self._dedup.get(("MODIFY", key), 0.0)
            if now - last_mod < 1.0:
                return
            self._dedup[("MODIFY", key)] = now

        t = threading.Thread(
            target=self._settle_worker,
            args=("MODIFY", norm, key, ""),
            daemon=True,
        )
        t.start()

    def on_moved(self, event):
        if event.is_directory:
            return
        norm = os.path.normpath(event.dest_path)
        src_norm = os.path.normpath(event.src_path)
        if self._is_ignored_path(norm):
            return
        key = os.path.normcase(norm)
        now = time.monotonic()
        with self._lock:
            last = self._dedup.get(("MOVE", key), 0.0)
            if now - last < 1.0:
                return
            self._dedup[("MOVE", key)] = now

        t = threading.Thread(
            target=self._settle_worker,
            args=("MOVE", norm, key, src_norm),
            daemon=True,
        )
        t.start()

    def on_deleted(self, event):
        if event.is_directory:
            return
        norm = os.path.normpath(event.src_path)
        if self._is_ignored_path(norm):
            return
        key = os.path.normcase(norm)
        now = time.monotonic()
        with self._lock:
            last = self._dedup.get(("DELETE", key), 0.0)
            if now - last < 1.0:
                return
            self._dedup[("DELETE", key)] = now
        self._persist_transfer("DELETE", norm, file_size=0, sha256_hash="")


def _resolve_drive_metadata(wmi_conn, drive_letter):
    """Walk LogicalDisk -> DiskPartition -> DiskDrive to resolve USB hardware info."""
    meta = {
        "device_name": "Removable USB Storage",
        "manufacturer": "Unknown",
        "serial_number": "Unknown",
        "device_type": "Removable Disk",
    }
    try:
        clean_drive = drive_letter.rstrip("\\")
        for ld in wmi_conn.Win32_LogicalDisk(DeviceID=clean_drive):
            for part in ld.associators("Win32_LogicalDiskToPartition"):
                for disk in part.associators("Win32_DiskDriveToDiskPartition"):
                    meta["device_name"] = (disk.Model or disk.Caption or meta["device_name"]).strip()
                    meta["manufacturer"] = (disk.Manufacturer or "Unknown").strip()
                    meta["serial_number"] = (disk.SerialNumber or "Unknown").strip()
                    meta["device_type"] = (disk.MediaType or disk.InterfaceType or "USB").strip()
                    return meta
    except Exception:
        pass
    return meta


def _usb_worker(stop_event):
    if not _WMI_AVAILABLE:
        return

    observers = {}
    device_cache = {}
    hostname = socket.gethostname()
    username = getpass.getuser()

    try:
        pythoncom.CoInitialize()
        wmi_conn = wmi.WMI()
        watcher = wmi_conn.Win32_VolumeChangeEvent.watch_for(notification_type="Creation")
        print("[USBMonitor] WMI Win32_VolumeChangeEvent listener active.")
    except Exception as exc:
        print(f"[USBMonitor] WARNING: WMI listener unavailable ({exc}).")
        try:
            pythoncom.CoUninitialize()
        except Exception:
            pass
        return

    try:
        while not stop_event.is_set():
            try:
                evt = watcher(timeout_ms=1000)
            except wmi.x_wmi_timed_out:
                continue
            except Exception as exc:
                print(f"[USBMonitor] Watcher error: {exc}")
                time.sleep(2.0)
                continue

            event_type = getattr(evt, "EventType", None)
            drive_name = getattr(evt, "DriveName", "") or ""
            if not drive_name:
                continue

            if event_type == 2:
                meta = _resolve_drive_metadata(wmi_conn, drive_name)
                device_cache[drive_name] = meta
                raw_str = (
                    f"EventType=2; Drive={drive_name}; Model={meta['device_name']}; "
                    f"Manufacturer={meta['manufacturer']}; Serial={meta['serial_number']}"
                )
                database.insert_usb_event(
                    action="INSERT",
                    drive_letter=drive_name,
                    device_name=meta["device_name"],
                    manufacturer=meta["manufacturer"],
                    serial_number=meta["serial_number"],
                    device_type=meta["device_type"],
                    username=username,
                    hostname=hostname,
                    event_id="WMI-2003",
                    severity="LOW",
                    raw_data=raw_str,
                )
                database.insert_usb_log("INSERT", drive_name, files_transferred=0)
                engine.handle_usb_event("INSERT", drive_name, meta["device_name"], raw_str)

                mount_root = drive_name if drive_name.endswith("\\") else f"{drive_name}\\"
                if _WATCHDOG_AVAILABLE and os.path.exists(mount_root) and drive_name not in observers:
                    try:
                        obs = Observer()
                        handler = USBFileTransferHandler(
                            drive_name,
                            meta["device_name"],
                            serial_number=meta["serial_number"],
                        )
                        obs.schedule(handler, mount_root, recursive=True)
                        obs.start()
                        observers[drive_name] = obs
                        print(f"[USBMonitor] Attached file transfer watcher to {mount_root}")
                    except Exception as exc:
                        print(f"[USBMonitor] Could not watch {mount_root}: {exc}")

            elif event_type == 3:
                meta = device_cache.pop(
                    drive_name,
                    {
                        "device_name": "Removable USB Storage",
                        "manufacturer": "Unknown",
                        "serial_number": "Unknown",
                        "device_type": "Removable Disk",
                    },
                )
                obs = observers.pop(drive_name, None)
                if obs is not None:
                    try:
                        obs.stop()
                        obs.join(timeout=2)
                    except Exception:
                        pass

                raw_str = f"EventType=3; Drive={drive_name}; Model={meta['device_name']}"
                database.insert_usb_event(
                    action="REMOVE",
                    drive_letter=drive_name,
                    device_name=meta["device_name"],
                    manufacturer=meta["manufacturer"],
                    serial_number=meta["serial_number"],
                    device_type=meta["device_type"],
                    username=username,
                    hostname=hostname,
                    event_id="WMI-2004",
                    severity="LOW",
                    raw_data=raw_str,
                )
                database.insert_usb_log("REMOVE", drive_name, files_transferred=0)
                engine.handle_usb_event("REMOVE", drive_name, meta["device_name"], raw_str)
    finally:
        for obs in observers.values():
            try:
                obs.stop()
                obs.join(timeout=1)
            except Exception:
                pass
        try:
            pythoncom.CoUninitialize()
        except Exception:
            pass


def start_usb_monitor(stop_event=None):
    """Start WMI USB volume monitoring daemon thread."""
    if not _WMI_AVAILABLE:
        print(
            f"[USBMonitor] WARNING: WMI/pythoncom unavailable ({_WMI_IMPORT_ERR}); "
            "USB monitor disabled."
        )
        return None

    evt = stop_event or threading.Event()
    t = threading.Thread(
        target=_usb_worker,
        args=(evt,),
        name="USBMonitor",
        daemon=True,
    )
    t.start()
    return t
