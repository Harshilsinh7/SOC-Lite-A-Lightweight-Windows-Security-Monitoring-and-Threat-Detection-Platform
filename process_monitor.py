"""psutil process spawn monitor flagging suspicious parent-child chains."""

import os
import re
import sys
import threading
import time

import psutil

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine.detection_engine import engine

POLL_INTERVAL_SECONDS = 0.5

OFFICE_PARENTS = {"winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"}
SCRIPT_CHILDREN = {
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
}
SHELL_NAMES = {"powershell.exe", "pwsh.exe"}
_SUSPICIOUS_PS_CLI_RE = re.compile(
    r"(?i)(-(?:encodedcommand|enc|e)\s+|set-mppreference|disablerealtimemonitoring|"
    r"executionpolicy\s+bypass|invoke-expression|downloadstring|net\.webclient)"
)


def _process_worker(stop_event):
    self_pid = os.getpid()
    seen_pids = set()
    pid_names = {}

    # Seed currently running PIDs at startup to avoid replaying boot-time processes
    for proc in psutil.process_iter(["pid", "name"]):
        try:
            pid = proc.info["pid"]
            name = (proc.info.get("name") or "").lower()
            seen_pids.add(pid)
            pid_names[pid] = name
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    print("[ProcessMonitor] Monitoring process creation every 0.5s.")

    while not stop_event.is_set():
        current_pids = set()
        for proc in psutil.process_iter(["pid", "name", "ppid", "cmdline"]):
            try:
                info = proc.info
                pid = info["pid"]
                name = (info.get("name") or "").lower()
                ppid = info.get("ppid")
                cmdline_list = info.get("cmdline") or []
                cmdline = " ".join(cmdline_list) if isinstance(cmdline_list, list) else str(cmdline_list)

                current_pids.add(pid)
                pid_names[pid] = name

                if pid in seen_pids:
                    continue
                seen_pids.add(pid)

                parent_name = pid_names.get(ppid, "")
                if not parent_name and ppid:
                    try:
                        parent_name = (psutil.Process(ppid).name() or "").lower()
                        pid_names[ppid] = parent_name
                    except (psutil.NoSuchProcess, psutil.AccessDenied):
                        parent_name = "unknown"

                if parent_name in OFFICE_PARENTS and name in SCRIPT_CHILDREN:
                    engine.handle_process_event(
                        parent_name=parent_name,
                        child_name=name,
                        pid=pid,
                        ppid=ppid,
                        cmdline=cmdline,
                        severity="HIGH",
                    )
                elif parent_name == "cmd.exe" and name in SHELL_NAMES:
                    engine.handle_process_event(
                        parent_name=parent_name,
                        child_name=name,
                        pid=pid,
                        ppid=ppid,
                        cmdline=cmdline,
                        severity="MEDIUM",
                    )

                if name in SHELL_NAMES and ppid != self_pid and cmdline and _SUSPICIOUS_PS_CLI_RE.search(cmdline):
                    engine.handle_powershell_event(
                        script_block=cmdline,
                        computer="",
                        pid=str(pid),
                        raw_data=f"Process={name} PID={pid} PPID={ppid} Cmdline={cmdline}",
                    )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        # Prune exited PIDs cleanly
        stale = seen_pids - current_pids
        for dead in stale:
            seen_pids.discard(dead)
            pid_names.pop(dead, None)

        stop_event.wait(POLL_INTERVAL_SECONDS)


def start_process_monitor(stop_event=None):
    """Start 0.5s psutil process monitor daemon thread."""
    evt = stop_event or threading.Event()
    t = threading.Thread(
        target=_process_worker,
        args=(evt,),
        name="ProcessMonitor",
        daemon=True,
    )
    t.start()
    return t
