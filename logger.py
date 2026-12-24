"""Stdout/stderr interception and unified file/console logging for SOC-Lite."""

import logging
import os
import re
import sys
import threading

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_FILE = os.path.join(BASE_DIR, "soc_lite.log")

_ORIG_STDOUT = sys.stdout
_ORIG_STDERR = sys.stderr

_LOG_LINE_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) - ([A-Z]+) - (.*)$"
)
_INIT_LOCK = threading.Lock()
_INITIALIZED = False


class _SafeConsoleStream:
    """Wraps console stdout so Unicode characters never raise encoding errors on Windows."""

    def __init__(self, stream):
        self._stream = stream

    def write(self, data):
        if self._stream is None:
            return
        try:
            self._stream.write(data)
        except UnicodeEncodeError:
            enc = getattr(self._stream, "encoding", None) or "ascii"
            safe = data.encode(enc, errors="replace").decode(enc, errors="replace")
            self._stream.write(safe)
        except Exception:
            pass

    def flush(self):
        if self._stream is not None:
            try:
                self._stream.flush()
            except Exception:
                pass

    @property
    def encoding(self):
        return getattr(self._stream, "encoding", "utf-8")


class StreamToLogger:
    """File-like stream object that redirects writes to a Python logger."""

    def __init__(self, logger_instance, log_level=logging.INFO):
        self.logger = logger_instance
        self.log_level = log_level
        self._local = threading.local()

    def write(self, buf):
        if not buf:
            return 0
        if isinstance(buf, bytes):
            buf = buf.decode("utf-8", errors="replace")
        if getattr(self._local, "writing", False):
            return len(buf)
        self._local.writing = True
        try:
            buffer = getattr(self._local, "buffer", "") + str(buf)
            while "\n" in buffer:
                line, buffer = buffer.split("\n", 1)
                stripped = line.rstrip("\r")
                if stripped.strip():
                    self.logger.log(self.log_level, stripped)
            self._local.buffer = buffer
        finally:
            self._local.writing = False
        return len(buf)

    def flush(self):
        if getattr(self._local, "writing", False):
            return
        self._local.writing = True
        try:
            remaining = getattr(self._local, "buffer", "").strip()
            if remaining:
                self.logger.log(self.log_level, remaining)
            self._local.buffer = ""
        finally:
            self._local.writing = False

    def isatty(self):
        return False

    @property
    def encoding(self):
        return "utf-8"


def setup_logger():
    """Configure root SOC-Lite logger and redirect stdout/stderr."""
    global _INITIALIZED
    with _INIT_LOCK:
        soc_logger = logging.getLogger("soc_lite")
        if _INITIALIZED:
            return soc_logger

        soc_logger.setLevel(logging.INFO)
        soc_logger.propagate = False

        formatter = logging.Formatter(
            "%(asctime)s - %(levelname)s - %(message)s",
            datefmt="%Y-%m-%d %H:%M:%S",
        )

        file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
        file_handler.setLevel(logging.INFO)
        file_handler.setFormatter(formatter)

        console_handler = logging.StreamHandler(_SafeConsoleStream(_ORIG_STDOUT))
        console_handler.setLevel(logging.INFO)
        console_handler.setFormatter(formatter)

        soc_logger.handlers.clear()
        soc_logger.addHandler(file_handler)
        soc_logger.addHandler(console_handler)

        # Suppress noisy HTTP polling logs from Flask / Werkzeug
        logging.getLogger("werkzeug").setLevel(logging.ERROR)

        if not isinstance(sys.stdout, StreamToLogger):
            sys.stdout = StreamToLogger(soc_logger, logging.INFO)
        if not isinstance(sys.stderr, StreamToLogger):
            sys.stderr = StreamToLogger(soc_logger, logging.ERROR)

        _INITIALIZED = True
        return soc_logger


logger = setup_logger()


def get_log_lines(limit=40):
    """Return the most recent parsed log entries from soc_lite.log."""
    if not os.path.exists(LOG_FILE):
        return []

    parsed = []
    try:
        with open(LOG_FILE, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return []

    for raw_line in lines[-max(limit * 2, limit):]:
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue
        match = _LOG_LINE_RE.match(line)
        if match:
            parsed.append(
                {
                    "timestamp": match.group(1),
                    "level": match.group(2),
                    "message": match.group(3),
                }
            )
        elif parsed:
            parsed[-1]["message"] += f"\n{line}"
        else:
            parsed.append({"timestamp": "", "level": "INFO", "message": line})

    return parsed[-limit:]
