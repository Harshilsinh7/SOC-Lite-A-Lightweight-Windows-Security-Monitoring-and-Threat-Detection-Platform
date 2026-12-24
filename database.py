"""SQLite persistence, schema migrations, query helpers, and backup/restore for SOC-Lite."""

import argparse
import json
import os
import shutil
import sqlite3
from datetime import datetime

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CONFIG_PATH = os.path.join(BASE_DIR, "soc_config.json")


def load_machine_config():
    """Load machine-specific configuration from soc_config.json if present."""
    if not os.path.exists(CONFIG_PATH):
        return {}
    try:
        with open(CONFIG_PATH, "r", encoding="utf-8") as fh:
            data = json.load(fh)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _resolve_db_path():
    env_path = os.environ.get("SOC_DB_PATH")
    if env_path:
        return env_path
    cfg = load_machine_config()
    cfg_db = cfg.get("db_path")
    if cfg_db:
        if os.path.isabs(cfg_db):
            return cfg_db
        return os.path.join(BASE_DIR, cfg_db)
    return os.path.join(BASE_DIR, "soc_lite.db")


DB_PATH = _resolve_db_path()


def _now_iso():
    return datetime.now().isoformat(timespec="seconds")


def get_connection():
    """Create a SQLite connection configured with Row factory and busy timeout."""
    conn = sqlite3.connect(DB_PATH, timeout=15.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def _add_col(conn, table, col, coltype="TEXT"):
    """Safely add a column to an existing table if missing."""
    cursor = conn.cursor()
    cursor.execute(f"PRAGMA table_info({table})")
    existing = {row["name"] for row in cursor.fetchall()}
    if col not in existing:
        cursor.execute(f"ALTER TABLE {table} ADD COLUMN {col} {coltype}")


def init_db():
    """Initialize all 6 SOC-Lite tables and apply non-destructive migrations."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")

        # 1. Unified Threat Stream for Windows & Linux
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                event_type TEXT,
                severity TEXT,
                description TEXT,
                raw_data TEXT,
                mitre_technique TEXT,
                source_path TEXT,
                destination_path TEXT,
                source_match_method TEXT,
                risk_score INTEGER DEFAULT 0,
                risk_reason TEXT DEFAULT ''
            )
            """
        )
        _add_col(conn, "alerts", "mitre_technique", "TEXT")
        _add_col(conn, "alerts", "source_path", "TEXT")
        _add_col(conn, "alerts", "destination_path", "TEXT")
        _add_col(conn, "alerts", "source_match_method", "TEXT")
        _add_col(conn, "alerts", "risk_score", "INTEGER DEFAULT 0")
        _add_col(conn, "alerts", "risk_reason", "TEXT DEFAULT ''")

        # 2. Endpoint Security Health snapshots
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS system_health (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                defender_status TEXT,
                firewall_status TEXT,
                updates_status TEXT,
                defender_raw TEXT,
                firewall_raw TEXT
            )
            """
        )
        _add_col(conn, "system_health", "defender_raw", "TEXT")
        _add_col(conn, "system_health", "firewall_raw", "TEXT")

        # 3. Legacy USB bridge table
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS usb_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                action TEXT,
                drive_letter TEXT,
                files_transferred INTEGER
            )
            """
        )

        # 4. Detailed USB Device events
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS usb_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                action TEXT,
                drive_letter TEXT,
                device_name TEXT,
                manufacturer TEXT,
                serial_number TEXT,
                device_type TEXT,
                username TEXT,
                hostname TEXT,
                event_id TEXT,
                severity TEXT,
                raw_data TEXT
            )
            """
        )

        # 5. USB File Transfer telemetry
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS file_transfer_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                username TEXT,
                source_path TEXT,
                destination_path TEXT,
                file_name TEXT,
                file_extension TEXT,
                file_size_bytes INTEGER,
                operation TEXT,
                usb_device TEXT,
                drive_letter TEXT,
                sha256_hash TEXT,
                severity TEXT,
                detection_rule TEXT,
                raw_data TEXT,
                source_match_method TEXT,
                risk_score INTEGER DEFAULT 0,
                risk_reason TEXT DEFAULT ''
            )
            """
        )
        _add_col(conn, "file_transfer_events", "source_match_method", "TEXT")
        _add_col(conn, "file_transfer_events", "risk_score", "INTEGER DEFAULT 0")
        _add_col(conn, "file_transfer_events", "risk_reason", "TEXT DEFAULT ''")

        # 6. Local SHA-256 file index strictly for D:\soc\ source correlation
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS soc_file_index (
                full_path TEXT PRIMARY KEY,
                filename TEXT,
                size_bytes INTEGER,
                sha256 TEXT,
                last_modified REAL
            )
            """
        )
        cur.execute(
            "CREATE INDEX IF NOT EXISTS idx_soc_file_index_sha256 ON soc_file_index(sha256)"
        )

        # 7. Remote Linux/Ubuntu endpoint events
        cur.execute(
            """
            CREATE TABLE IF NOT EXISTS linux_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                received_at TEXT,
                hostname TEXT,
                service TEXT,
                pid TEXT,
                source_file TEXT,
                event_type TEXT,
                severity TEXT,
                message TEXT,
                mitre_technique TEXT,
                raw TEXT
            )
            """
        )

        conn.commit()
    finally:
        conn.close()


def insert_alert(
    event_type,
    severity,
    description,
    raw_data="",
    mitre_technique="",
    timestamp=None,
    source_path="",
    destination_path="",
    source_match_method="",
    risk_score=0,
    risk_reason="",
):
    """Insert an alert into the unified alerts table."""
    ts = timestamp or _now_iso()
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO alerts (
                timestamp, event_type, severity, description, raw_data, mitre_technique,
                source_path, destination_path, source_match_method, risk_score, risk_reason
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                event_type,
                severity,
                description,
                raw_data,
                mitre_technique,
                source_path,
                destination_path,
                source_match_method,
                int(risk_score or 0),
                risk_reason,
            ),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def insert_linux_event(
    timestamp,
    received_at,
    hostname,
    service,
    pid,
    source_file,
    event_type,
    severity,
    message,
    mitre_technique="",
    raw="",
):
    """Insert a remote Linux endpoint event into linux_events."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO linux_events (
                timestamp, received_at, hostname, service, pid, source_file,
                event_type, severity, message, mitre_technique, raw
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                timestamp or _now_iso(),
                received_at or _now_iso(),
                hostname,
                service,
                str(pid) if pid is not None else "",
                source_file,
                event_type,
                severity,
                message,
                mitre_technique,
                raw,
            ),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def get_linux_events(limit=200):
    """Return recent Linux endpoint events ordered newest first."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM linux_events ORDER BY id DESC LIMIT ?",
            (int(limit),),
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_linux_stats():
    """Return aggregate statistics for Linux endpoint telemetry."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                COUNT(*) AS total,
                SUM(CASE WHEN UPPER(severity) = 'HIGH' THEN 1 ELSE 0 END) AS high,
                SUM(CASE WHEN event_type IN ('SSH_FAILED_LOGIN', 'SSH_INVALID_USER', 'SSH_ROOT_LOGIN') THEN 1 ELSE 0 END) AS ssh_failures,
                SUM(CASE WHEN event_type = 'SSH_BRUTE_FORCE' THEN 1 ELSE 0 END) AS brute_force,
                SUM(CASE WHEN event_type IN (
                    'SU_TO_ROOT', 'SUDO_ROOT_EXEC', 'SUDO_SUCCESS',
                    'SUDO_FAILED', 'PRIV_ESCALATION', 'USER_CREATED',
                    'SHADOW_ACCESS', 'SUID_MODIFIED'
                ) THEN 1 ELSE 0 END) AS privesc,
                COUNT(DISTINCT CASE WHEN hostname IS NOT NULL AND hostname != '' THEN hostname END) AS unique_hosts
            FROM linux_events
            """
        )
        row = cur.fetchone()
        if not row:
            return {
                "total": 0,
                "high": 0,
                "ssh_failures": 0,
                "brute_force": 0,
                "privesc": 0,
                "unique_hosts": 0,
            }
        return {
            "total": row["total"] or 0,
            "high": row["high"] or 0,
            "ssh_failures": row["ssh_failures"] or 0,
            "brute_force": row["brute_force"] or 0,
            "privesc": row["privesc"] or 0,
            "unique_hosts": row["unique_hosts"] or 0,
        }
    finally:
        conn.close()


def insert_health(
    defender_status,
    firewall_status,
    updates_status,
    defender_raw="",
    firewall_raw="",
    timestamp=None,
):
    """Insert an endpoint security health snapshot."""
    ts = timestamp or _now_iso()
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO system_health (
                timestamp, defender_status, firewall_status, updates_status,
                defender_raw, firewall_raw
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (ts, defender_status, firewall_status, updates_status, defender_raw, firewall_raw),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def insert_usb_log(action, drive_letter, files_transferred=0, timestamp=None):
    """Insert a legacy USB log entry into usb_logs."""
    ts = timestamp or _now_iso()
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO usb_logs (timestamp, action, drive_letter, files_transferred)
            VALUES (?, ?, ?, ?)
            """,
            (ts, action, drive_letter, int(files_transferred)),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def insert_usb_event(
    action,
    drive_letter,
    device_name="",
    manufacturer="",
    serial_number="",
    device_type="",
    username="",
    hostname="",
    event_id="",
    severity="LOW",
    raw_data="",
    timestamp=None,
):
    """Insert a detailed USB device insertion/removal event."""
    ts = timestamp or _now_iso()
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO usb_events (
                timestamp, action, drive_letter, device_name, manufacturer,
                serial_number, device_type, username, hostname, event_id,
                severity, raw_data
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                action,
                drive_letter,
                device_name,
                manufacturer,
                serial_number,
                device_type,
                username,
                hostname,
                event_id,
                severity,
                raw_data,
            ),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def insert_file_transfer(
    username,
    source_path,
    destination_path,
    file_name,
    file_extension,
    file_size_bytes,
    operation,
    usb_device,
    drive_letter,
    sha256_hash="",
    severity="LOW",
    detection_rule="",
    raw_data="",
    timestamp=None,
    source_match_method="",
    risk_score=0,
    risk_reason="",
):
    """Insert a USB file transfer telemetry record."""
    ts = timestamp or _now_iso()
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            INSERT INTO file_transfer_events (
                timestamp, username, source_path, destination_path, file_name,
                file_extension, file_size_bytes, operation, usb_device, drive_letter,
                sha256_hash, severity, detection_rule, raw_data, source_match_method,
                risk_score, risk_reason
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ts,
                username,
                source_path,
                destination_path,
                file_name,
                file_extension,
                int(file_size_bytes or 0),
                operation,
                usb_device,
                drive_letter,
                sha256_hash,
                severity,
                detection_rule,
                raw_data,
                source_match_method,
                int(risk_score or 0),
                risk_reason,
            ),
        )
        conn.commit()
        return cur.lastrowid
    finally:
        conn.close()


def upsert_soc_index_entry(full_path, filename, size_bytes, sha256, last_modified):
    """Insert or update a file entry in the D:\\soc\\ SHA-256 index."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM soc_file_index WHERE LOWER(full_path) = LOWER(?)", (full_path,))
        cur.execute(
            """
            INSERT INTO soc_file_index (full_path, filename, size_bytes, sha256, last_modified)
            VALUES (?, ?, ?, ?, ?)
            """,
            (full_path, filename, int(size_bytes or 0), sha256 or "", float(last_modified or 0.0)),
        )
        conn.commit()
    finally:
        conn.close()


def delete_soc_index_entry(full_path):
    """Remove a file entry from the D:\\soc\\ SHA-256 index (case-insensitive on Windows)."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM soc_file_index WHERE LOWER(full_path) = LOWER(?)", (full_path,))
        conn.commit()
    finally:
        conn.close()


def replace_soc_index(entries):
    """Atomically replace the D:\\soc\\ index with verified scan entries."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("DELETE FROM soc_file_index")
        cur.executemany(
            """
            INSERT INTO soc_file_index (full_path, filename, size_bytes, sha256, last_modified)
            VALUES (?, ?, ?, ?, ?)
            """,
            [
                (
                    e["full_path"],
                    e["filename"],
                    int(e.get("size_bytes") or 0),
                    e.get("sha256") or "",
                    float(e.get("last_modified") or 0.0),
                )
                for e in entries
            ],
        )
        conn.commit()
    finally:
        conn.close()


def find_soc_index_by_sha256(sha256_hash):
    """Return indexed D:\\soc\\ entries matching sha256_hash."""
    if not sha256_hash:
        return []
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM soc_file_index WHERE sha256 = ? ORDER BY full_path ASC",
            (sha256_hash,),
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_recent_alerts(limit=20):
    """Return recent alerts ordered newest first. If limit is None, returns all alerts."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        if limit is None:
            cur.execute("SELECT * FROM alerts ORDER BY id DESC")
        else:
            cur.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (int(limit),))
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_alerts_by_types(event_types, limit=200):
    """Return alerts matching any event_type in event_types."""
    if not event_types:
        return get_recent_alerts(limit=limit)
    conn = get_connection()
    try:
        cur = conn.cursor()
        placeholders = ",".join("?" for _ in event_types)
        params = list(event_types) + [int(limit)]
        cur.execute(
            f"SELECT * FROM alerts WHERE event_type IN ({placeholders}) ORDER BY id DESC LIMIT ?",
            params,
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_latest_health():
    """Return the latest endpoint security health snapshot."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT * FROM system_health ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        if row:
            return dict(row)
        return {
            "id": None,
            "timestamp": "",
            "defender_status": "Checking...",
            "firewall_status": "Checking...",
            "updates_status": "Checking...",
            "defender_raw": "",
            "firewall_raw": "",
        }
    finally:
        conn.close()


def get_severity_stats():
    """Return alert counts grouped by severity plus total."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT UPPER(severity) AS sev, COUNT(*) AS cnt
            FROM alerts
            GROUP BY UPPER(severity)
            """
        )
        counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
        for row in cur.fetchall():
            sev = row["sev"]
            if sev in counts:
                counts[sev] = row["cnt"]
        counts["TOTAL"] = counts["LOW"] + counts["MEDIUM"] + counts["HIGH"] + counts["CRITICAL"]
        return counts
    finally:
        conn.close()


def get_category_counts():
    """Return security category and USB summary counts for dashboard stat cards."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                SUM(CASE WHEN event_type LIKE 'POWERSHELL%' OR event_type = 'SUSPICIOUS_POWERSHELL' THEN 1 ELSE 0 END) AS ps_alerts,
                SUM(CASE WHEN event_type IN ('FAILED_LOGON', 'BRUTE_FORCE_ATTEMPT', 'SSH_FAILED_LOGIN', 'SSH_BRUTE_FORCE', 'SSH_INVALID_USER', 'SUDO_FAILED') THEN 1 ELSE 0 END) AS failed_logins,
                SUM(CASE WHEN event_type = 'LOG_CLEARED' THEN 1 ELSE 0 END) AS log_tampering,
                SUM(CASE WHEN event_type IN ('SERVICE_TAMPERING', 'SERVICE_STOPPED', 'FIREWALL_TAMPER') THEN 1 ELSE 0 END) AS service_alerts
            FROM alerts
            """
        )
        row = cur.fetchone()

        cur.execute(
            """
            SELECT
                SUM(CASE WHEN UPPER(action) = 'INSERT' THEN 1 ELSE 0 END) AS usb_insertions,
                SUM(CASE WHEN UPPER(action) = 'REMOVE' THEN 1 ELSE 0 END) AS usb_removals,
                SUM(CASE WHEN UPPER(severity) IN ('HIGH', 'CRITICAL') THEN 1 ELSE 0 END) AS usb_events_high
            FROM usb_events
            """
        )
        usb_row = cur.fetchone()

        cur.execute(
            """
            SELECT
                COUNT(*) AS usb_transfers,
                SUM(CASE WHEN UPPER(severity) IN ('HIGH', 'CRITICAL') THEN 1 ELSE 0 END) AS usb_transfers_high
            FROM file_transfer_events
            """
        )
        tx_row = cur.fetchone()

        usb_high = (usb_row["usb_events_high"] or 0) + (tx_row["usb_transfers_high"] or 0)
        return {
            "PS_ALERTS": (row["ps_alerts"] or 0) if row else 0,
            "FAILED_LOGINS": (row["failed_logins"] or 0) if row else 0,
            "LOG_TAMPERING": (row["log_tampering"] or 0) if row else 0,
            "SERVICE_ALERTS": (row["service_alerts"] or 0) if row else 0,
            "USB_INSERTIONS": (usb_row["usb_insertions"] or 0) if usb_row else 0,
            "USB_REMOVALS": (usb_row["usb_removals"] or 0) if usb_row else 0,
            "USB_TRANSFERS": (tx_row["usb_transfers"] or 0) if tx_row else 0,
            "USB_HIGH": usb_high,
        }
    finally:
        conn.close()


def get_usb_events(limit=200):
    """Return recent USB device insertion/removal events ordered newest first."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM usb_events ORDER BY id DESC LIMIT ?",
            (int(limit),),
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_file_transfers(limit=200):
    """Return recent USB file transfer telemetry ordered newest first."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM file_transfer_events ORDER BY id DESC LIMIT ?",
            (int(limit),),
        )
        return [dict(row) for row in cur.fetchall()]
    finally:
        conn.close()


def get_usb_stats():
    """Return aggregate USB device and file transfer statistics."""
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute(
            """
            SELECT
                COUNT(*) AS total_usb_events,
                SUM(CASE WHEN UPPER(action) = 'INSERT' THEN 1 ELSE 0 END) AS insertions,
                SUM(CASE WHEN UPPER(action) = 'REMOVE' THEN 1 ELSE 0 END) AS removals,
                SUM(CASE WHEN UPPER(severity) IN ('HIGH', 'CRITICAL') THEN 1 ELSE 0 END) AS usb_high
            FROM usb_events
            """
        )
        u = cur.fetchone()

        cur.execute(
            """
            SELECT
                COUNT(*) AS transfers,
                SUM(CASE WHEN UPPER(severity) IN ('HIGH', 'CRITICAL') THEN 1 ELSE 0 END) AS tx_high,
                COALESCE(SUM(file_size_bytes), 0) AS total_bytes
            FROM file_transfer_events
            """
        )
        t = cur.fetchone()

        insertions = (u["insertions"] or 0) if u else 0
        removals = (u["removals"] or 0) if u else 0
        transfers = (t["transfers"] or 0) if t else 0
        high_risk = ((u["usb_high"] or 0) if u else 0) + ((t["tx_high"] or 0) if t else 0)
        return {
            "total_usb_events": (u["total_usb_events"] or 0) if u else 0,
            "insertions": insertions,
            "removals": removals,
            "transfers": transfers,
            "high_risk": high_risk,
            "total_bytes": (t["total_bytes"] or 0) if t else 0,
            "USB_INSERTIONS": insertions,
            "USB_REMOVALS": removals,
            "USB_TRANSFERS": transfers,
            "USB_HIGH": high_risk,
        }
    finally:
        conn.close()


def verify_database_integrity(db_file=None):
    """Run SQLite PRAGMA integrity_check on the specified database file."""
    target = db_file or DB_PATH
    if not os.path.exists(target):
        return False, "Database file does not exist"
    conn = sqlite3.connect(target, timeout=15.0)
    try:
        cur = conn.cursor()
        cur.execute("PRAGMA integrity_check")
        result = cur.fetchone()
        ok = bool(result and result[0] == "ok")
        return ok, (result[0] if result else "unknown")
    finally:
        conn.close()


def backup_database(backup_dir=None):
    """Create a verified online SQLite backup without disrupting the live database."""
    if not os.path.exists(DB_PATH):
        raise FileNotFoundError(f"Database not found at {DB_PATH}")
    default_dir = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "backups")
    target_dir = backup_dir or default_dir
    os.makedirs(target_dir, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_path = os.path.join(target_dir, f"soc_lite_backup_{stamp}.db")

    src = sqlite3.connect(DB_PATH, timeout=15.0)
    dst = sqlite3.connect(backup_path, timeout=15.0)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    ok, msg = verify_database_integrity(backup_path)
    if not ok:
        raise RuntimeError(f"Backup integrity verification failed: {msg}")
    return backup_path


def restore_database(backup_path):
    """Restore soc_lite.db from a verified backup, preserving a pre-restore snapshot."""
    if not os.path.exists(backup_path):
        raise FileNotFoundError(f"Backup file not found: {backup_path}")
    ok, msg = verify_database_integrity(backup_path)
    if not ok:
        raise RuntimeError(f"Refusing to restore invalid backup ({msg})")

    if os.path.exists(DB_PATH):
        pre_restore_dir = os.path.join(os.path.dirname(os.path.abspath(DB_PATH)), "backups")
        os.makedirs(pre_restore_dir, exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        shutil.copy2(DB_PATH, os.path.join(pre_restore_dir, f"pre_restore_{stamp}.db"))

    src = sqlite3.connect(backup_path, timeout=15.0)
    dst = sqlite3.connect(DB_PATH, timeout=15.0)
    try:
        src.backup(dst)
    finally:
        dst.close()
        src.close()

    ok_post, msg_post = verify_database_integrity(DB_PATH)
    if not ok_post:
        raise RuntimeError(f"Restored database failed integrity check: {msg_post}")
    return True


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="SOC-Lite database management utility")
    parser.add_argument("--init", action="store_true", help="Initialize or migrate database schema")
    parser.add_argument("--verify", action="store_true", help="Run SQLite integrity check")
    parser.add_argument("--backup", action="store_true", help="Create a verified backup")
    parser.add_argument("--restore", metavar="PATH", help="Restore database from backup file")
    args = parser.parse_args()

    if args.init:
        init_db()
        print(f"Database initialized at {DB_PATH}")
    if args.backup:
        out = backup_database()
        print(f"Verified backup created: {out}")
    if args.restore:
        restore_database(args.restore)
        print(f"Database restored and verified from: {args.restore}")
    if args.verify:
        valid, detail = verify_database_integrity()
        print(f"Integrity check: valid={valid} detail={detail}")
