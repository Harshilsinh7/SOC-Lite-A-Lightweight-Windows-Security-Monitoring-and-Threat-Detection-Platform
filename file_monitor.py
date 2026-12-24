"""File Integrity Monitoring (FIM) watcher and local SHA-256 index scoped strictly to D:\\soc\\."""

import hashlib
import os
import sys
import threading
import time

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import database
import logger
from engine.detection_engine import engine

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
    _WATCHDOG_AVAILABLE = True
except (ImportError, Exception) as exc:
    FileSystemEventHandler = object
    Observer = None
    _WATCHDOG_AVAILABLE = False
    _IMPORT_ERR = exc

DEFAULT_ALLOWED_MONITORED_FOLDER = r"D:\soc"
MAX_INDEX_HASH_BYTES = 52_428_800  # 50 MB
UNMATCHED_SOURCE_LABEL = r"Unknown (not found in D:\soc\)"

_PROJECT_ROOT = os.path.normcase(
    os.path.realpath(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
)
_EXCLUDED_DIR_PARTS = {".venv", "venv", "env", "__pycache__", ".git"}
_EXCLUDED_SUFFIXES = (
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".sqlite",
    ".sqlite-wal",
    ".sqlite-shm",
    ".sqlite-journal",
    ".sqlite3",
    ".log",
    ".pid",
    ".tmp",
)
_INDEX_LOCK = threading.Lock()


def _normalize_path(path):
    """Return case-normalized real absolute path for safe Windows comparison."""
    return os.path.normcase(os.path.realpath(os.path.abspath(path)))


def is_path_allowed(candidate_path, allowed_root):
    """Verify candidate_path is strictly inside allowed_root using os.path.commonpath."""
    if not candidate_path or not allowed_root:
        return False
    try:
        norm_root = _normalize_path(allowed_root)
        norm_candidate = _normalize_path(candidate_path)
        return os.path.commonpath([norm_root, norm_candidate]) == norm_root
    except (ValueError, TypeError, OSError):
        return False


def is_self_or_internal_artifact(candidate_path):
    """Return True for SOC-Lite's repo, venv, logs, PID, and SQLite database files."""
    if not candidate_path:
        return True
    try:
        norm_candidate = _normalize_path(candidate_path)
    except (ValueError, TypeError, OSError):
        return True

    # Exclude SOC-Lite's entire project directory even if placed inside/beside D:\soc
    try:
        if os.path.commonpath([_PROJECT_ROOT, norm_candidate]) == _PROJECT_ROOT:
            return True
    except (ValueError, TypeError, OSError):
        pass

    # Exclude explicit configured DB / WAL / log files regardless of location
    db_norm = _normalize_path(database.DB_PATH)
    log_norm = _normalize_path(logger.LOG_FILE)
    if norm_candidate in {
        db_norm,
        f"{db_norm}-wal",
        f"{db_norm}-shm",
        f"{db_norm}-journal",
        log_norm,
    }:
        return True

    # Exclude venv / cache / git directory segments and database/log file extensions
    parts = set(norm_candidate.split(os.sep))
    if parts & _EXCLUDED_DIR_PARTS:
        return True

    if os.path.basename(norm_candidate) == ".soc_write_check":
        return True

    return norm_candidate.endswith(_EXCLUDED_SUFFIXES)


def resolve_monitored_folder():
    """Return strictly the single configured allowlisted folder (no C:\\ or fallback dirs)."""
    cfg = database.load_machine_config()
    target = str(cfg.get("allowed_monitored_folder") or DEFAULT_ALLOWED_MONITORED_FOLDER).strip()
    if not target:
        return None
    try:
        resolved = os.path.realpath(os.path.abspath(target))
        os.makedirs(resolved, exist_ok=True)
        if not os.path.isdir(resolved):
            return None
        return resolved
    except OSError as exc:
        print(f"[FileMonitor] ERROR: Cannot access allowlisted folder '{target}': {exc}")
        return None


def _compute_file_metadata(file_path, settle=False):
    """Compute (size_bytes, sha256, last_modified) for an indexable file."""
    if settle:
        deadline = time.monotonic() + 2.0
        prev_size = -1
        while time.monotonic() < deadline:
            try:
                cur_size = os.path.getsize(file_path)
                with open(file_path, "rb"):
                    pass
                if cur_size == prev_size and cur_size >= 0:
                    break
                prev_size = cur_size
            except OSError:
                pass
            time.sleep(0.2)

    try:
        stat = os.stat(file_path)
        size = int(stat.st_size)
        mtime = float(stat.st_mtime)
        if size > MAX_INDEX_HASH_BYTES:
            return size, "SKIPPED_GT_50MB", mtime
        h = hashlib.sha256()
        with open(file_path, "rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
        return size, h.hexdigest(), mtime
    except OSError:
        return None


def _index_single_file(file_path, allowed_root, settle=False):
    """Update soc_file_index for a single file inside allowed_root."""
    if not is_path_allowed(file_path, allowed_root) or is_self_or_internal_artifact(file_path):
        return
    try:
        real_path = os.path.realpath(os.path.abspath(file_path))
    except OSError:
        return
    if not os.path.isfile(real_path):
        return

    meta = _compute_file_metadata(real_path, settle=settle)
    if meta is None:
        return
    size, sha256, mtime = meta
    with _INDEX_LOCK:
        database.upsert_soc_index_entry(
            full_path=real_path,
            filename=os.path.basename(real_path),
            size_bytes=size,
            sha256=sha256,
            last_modified=mtime,
        )


def sync_soc_index(allowed_root):
    """Scan ONLY allowed_root (no symlinks) and synchronize soc_file_index."""
    if not allowed_root or not os.path.isdir(allowed_root):
        return 0

    entries = []
    for root, dirs, files in os.walk(allowed_root, followlinks=False):
        dirs[:] = [
            d
            for d in dirs
            if d.lower() not in _EXCLUDED_DIR_PARTS
            and is_path_allowed(os.path.join(root, d), allowed_root)
            and not is_self_or_internal_artifact(os.path.join(root, d))
        ]
        for fname in files:
            candidate = os.path.join(root, fname)
            if not is_path_allowed(candidate, allowed_root) or is_self_or_internal_artifact(candidate):
                continue
            try:
                real_path = os.path.realpath(os.path.abspath(candidate))
            except OSError:
                continue
            if not is_path_allowed(real_path, allowed_root) or is_self_or_internal_artifact(real_path):
                continue
            meta = _compute_file_metadata(real_path, settle=False)
            if meta is None:
                continue
            size, sha256, mtime = meta
            entries.append(
                {
                    "full_path": real_path,
                    "filename": os.path.basename(real_path),
                    "size_bytes": size,
                    "sha256": sha256,
                    "last_modified": mtime,
                }
            )

    with _INDEX_LOCK:
        database.replace_soc_index(entries)
    print(f"[FileMonitor] Indexed {len(entries)} file(s) in {allowed_root} for source correlation.")
    return len(entries)


def correlate_source_from_index(sha256_hash, dest_filename=""):
    """Look up a USB file's SHA-256 strictly in the D:\\soc\\ index."""
    if not sha256_hash or sha256_hash == "SKIPPED_GT_50MB":
        return UNMATCHED_SOURCE_LABEL, "unmatched"

    allowed_root = resolve_monitored_folder() or DEFAULT_ALLOWED_MONITORED_FOLDER
    with _INDEX_LOCK:
        raw_matches = database.find_soc_index_by_sha256(sha256_hash)

    matches = [
        m
        for m in raw_matches
        if is_path_allowed(m.get("full_path", ""), allowed_root)
        and not is_self_or_internal_artifact(m.get("full_path", ""))
    ]
    if not matches:
        return UNMATCHED_SOURCE_LABEL, "unmatched"

    if len(matches) == 1:
        return matches[0]["full_path"], "sha256_exact_index"

    dest_lower = (dest_filename or "").lower()
    fname_matches = [m for m in matches if (m.get("filename") or "").lower() == dest_lower]
    if len(fname_matches) == 1:
        return fname_matches[0]["full_path"], "sha256_multiple_matches"

    return (
        f"Multiple matches in D:\\soc\\ ({len(matches)} identical files; e.g. {matches[0]['full_path']})",
        "sha256_multiple_matches",
    )


class MonitoredFolderHandler(FileSystemEventHandler):
    """Watchdog FIM handler strictly enforcing the single-folder allowlist and self-exclusions."""

    def __init__(self, allowed_root):
        super().__init__()
        self.allowed_root = _normalize_path(allowed_root)
        self._lock = threading.Lock()
        self._last_seen = {}

    def _should_skip(self, action, path):
        if not is_path_allowed(path, self.allowed_root):
            return True
        if is_self_or_internal_artifact(path):
            return True

        now = time.time()
        key = (action, _normalize_path(path))
        with self._lock:
            prev = self._last_seen.get(key, 0.0)
            if now - prev < 0.75:
                return True
            self._last_seen[key] = now
        return False

    def on_created(self, event):
        if not event.is_directory and not self._should_skip("CREATED", event.src_path):
            _index_single_file(event.src_path, self.allowed_root, settle=True)
            engine.handle_file_integrity_event("CREATED", event.src_path)

    def on_modified(self, event):
        if not event.is_directory and not self._should_skip("MODIFIED", event.src_path):
            _index_single_file(event.src_path, self.allowed_root, settle=True)
            engine.handle_file_integrity_event("MODIFIED", event.src_path)

    def on_deleted(self, event):
        if not event.is_directory and not self._should_skip("DELETED", event.src_path):
            try:
                real_src = os.path.realpath(os.path.abspath(event.src_path))
                with _INDEX_LOCK:
                    database.delete_soc_index_entry(real_src)
            except OSError:
                pass
            engine.handle_file_integrity_event("DELETED", event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return
        if is_path_allowed(event.src_path, self.allowed_root) and not is_self_or_internal_artifact(event.src_path):
            try:
                real_src = os.path.realpath(os.path.abspath(event.src_path))
                with _INDEX_LOCK:
                    database.delete_soc_index_entry(real_src)
            except OSError:
                pass

        dest_allowed = is_path_allowed(event.dest_path, self.allowed_root)
        if dest_allowed:
            _index_single_file(event.dest_path, self.allowed_root, settle=False)
        target = event.dest_path if dest_allowed else event.src_path
        if not self._should_skip("MOVED", target):
            engine.handle_file_integrity_event(
                "MOVED",
                target,
                raw_data=f"action=MOVED; src={event.src_path}; dest={event.dest_path}",
            )


def _fim_worker(watch_dir, stop_event):
    sync_soc_index(watch_dir)
    observer = Observer()
    handler = MonitoredFolderHandler(watch_dir)
    observer.schedule(handler, watch_dir, recursive=True)
    observer.start()
    print(f"[FileMonitor] Strict allowlist active — watching ONLY: {watch_dir}")
    try:
        while not stop_event.is_set():
            time.sleep(1.0)
    finally:
        observer.stop()
        observer.join(timeout=2)


def start_file_monitor(stop_event=None):
    """Start Watchdog File Integrity Monitor scoped strictly to allowed_monitored_folder."""
    if not _WATCHDOG_AVAILABLE:
        print(f"[FileMonitor] WARNING: watchdog unavailable ({_IMPORT_ERR}).")
        return None

    watch_dir = resolve_monitored_folder()
    if not watch_dir:
        print("[FileMonitor] WARNING: Allowlisted monitored folder unavailable; FIM disabled.")
        return None

    evt = stop_event or threading.Event()
    t = threading.Thread(
        target=_fim_worker,
        args=(watch_dir, evt),
        name="FileIntegrityMonitor",
        daemon=True,
    )
    t.start()
    return t
