"""Windows Event Log real-time EvtSubscribe collector for SOC-Lite."""

import os
import re
import sys
import threading
import time
import xml.etree.ElementTree as ET

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from engine.detection_engine import engine
from health_checker.system_health import is_health_ps_pid

try:
    import pywintypes
    import win32evtlog
    _PYWIN32_AVAILABLE = True
except (ImportError, Exception) as exc:
    win32evtlog = None
    pywintypes = None
    _PYWIN32_AVAILABLE = False
    _IMPORT_ERR = exc

_XML_NS_RE = re.compile(r'\s+xmlns(:\w+)?=(["\'])[^"\']*\2')

SUBSCRIPTIONS = [
    (
        "Security",
        "*[System[(EventID=4624 or EventID=4625 or EventID=1102)]]",
    ),
    (
        "System",
        "*[System[(EventID=104 or EventID=7036 or EventID=7040)]]",
    ),
    (
        "Microsoft-Windows-PowerShell/Operational",
        "*[System[(EventID=4104)]]",
    ),
]


def _text(elem, default=""):
    return elem.text.strip() if elem is not None and elem.text else default


def _parse_event_xml(xml_str):
    """Strip XML namespaces and extract structured fields safely."""
    clean_xml = _XML_NS_RE.sub("", xml_str)
    root = ET.fromstring(clean_xml)

    system = root.find("System")
    if system is None:
        return None

    event_id_el = system.find("EventID")
    computer_el = system.find("Computer")
    exec_el = system.find("Execution")

    event_id = _text(event_id_el)
    computer = _text(computer_el)
    pid = exec_el.attrib.get("ProcessID", "") if exec_el is not None else ""

    data_fields = {}
    event_data = root.find("EventData")
    if event_data is not None:
        for idx, item in enumerate(event_data.findall("Data")):
            name = item.attrib.get("Name") or f"param_{idx}"
            data_fields[name] = _text(item)

    user_data = root.find("UserData")
    if user_data is not None:
        for child in user_data.iter():
            if child is not user_data and child.tag not in ("UserData", "LogFileCleared"):
                val = _text(child)
                if val:
                    data_fields[child.tag] = val

    return {
        "event_id": event_id,
        "computer": computer,
        "pid": pid,
        "data": data_fields,
        "raw_xml": xml_str,
    }


def _dispatch_event(channel, parsed):
    if not parsed:
        return
    eid = parsed["event_id"]
    data = parsed["data"]
    computer = parsed["computer"]
    pid = parsed["pid"]
    raw_xml = parsed["raw_xml"]

    if eid == "4625":
        username = data.get("TargetUserName", "Unknown")
        ip_addr = data.get("IpAddress", "Unknown")
        engine.handle_failed_login(
            username=username,
            ip_address=ip_addr,
            raw_data=raw_xml,
            source="Windows Security (4625)",
        )
    elif eid == "4624":
        username = data.get("TargetUserName", "")
        logon_type = data.get("LogonType", "")
        if username and not username.endswith("$") and logon_type in ("2", "3", "10", "11"):
            print(
                f"[WinEventLog] Successful logon: user={username} type={logon_type} host={computer}"
            )
    elif eid in ("1102", "104"):
        log_name = data.get("Channel", channel)
        user = data.get("SubjectUserName", "Unknown")
        engine.handle_log_clear_event(
            log_name=log_name,
            user=user,
            computer=computer,
            event_id=eid,
            raw_data=raw_xml,
        )
    elif eid in ("7036", "7040"):
        svc_name = data.get("param1") or data.get("param_0") or data.get("ServiceName", "")
        state = data.get("param2") or data.get("param_1") or ""
        new_start = data.get("param3") or data.get("param_2") or ""
        svc_lower = svc_name.strip().lower()
        if svc_lower in engine.SECURITY_SERVICES:
            state_lower = f"{state} {new_start}".lower()
            if any(
                bad in state_lower
                for bad in ("stopped", "disabled", "paused", "demand start")
            ):
                engine.handle_service_tampering(
                    service_name=svc_name,
                    state=state,
                    startup_type=new_start,
                    event_id=eid,
                    raw_data=raw_xml,
                )
    elif eid == "4104":
        script_block = data.get("ScriptBlockText", "")
        script_path = data.get("Path", "").lower()
        # Skip SOC-Lite's own health probe processes and Microsoft built-in PS module loads
        if is_health_ps_pid(pid) or "\\windowspowershell\\v1.0\\modules\\" in script_path:
            return
        if script_block.strip() in (
            "Get-MpComputerStatus | Select-Object -Property RealTimeProtectionEnabled, AntivirusEnabled | ConvertTo-Json",
            "Get-NetFirewallProfile | Select-Object -Property Name, Enabled | ConvertTo-Json",
            "(New-Object -ComObject Microsoft.Update.AutoUpdate).Settings.NotificationLevel",
        ):
            return
        if script_block:
            engine.handle_powershell_event(
                script_block=script_block,
                computer=computer,
                pid=pid,
                raw_data=raw_xml,
            )


def _subscribe_worker(channel, query, stop_event):
    """Maintain an active EvtSubscribe handle on a dedicated daemon thread."""
    if not _PYWIN32_AVAILABLE:
        return

    def _callback(action, context, event_handle):
        if action != win32evtlog.EvtSubscribeActionDeliver:
            return 0
        try:
            xml_str = win32evtlog.EvtRender(event_handle, win32evtlog.EvtRenderEventXml)
            parsed = _parse_event_xml(xml_str)
            _dispatch_event(channel, parsed)
        except Exception as exc:
            print(f"[WinEventLog] Error parsing event from {channel}: {exc}")
        return 0

    try:
        sub_handle = win32evtlog.EvtSubscribe(
            channel,
            win32evtlog.EvtSubscribeToFutureEvents,
            Query=query,
            Callback=_callback,
        )
        print(f"[WinEventLog] Subscribed to channel: {channel}")
        while not stop_event.is_set():
            time.sleep(1.0)
        try:
            win32evtlog.EvtClose(sub_handle)
        except Exception:
            pass
    except Exception as exc:
        err_code = getattr(exc, "winerror", None)
        if err_code == 5 or "Access is denied" in str(exc):
            print(
                f"[WinEventLog] WARNING: Access denied on '{channel}' channel. "
                "Run as Administrator to monitor Security events."
            )
        else:
            print(f"[WinEventLog] WARNING: Failed to subscribe to '{channel}': {exc}")


def start_collector(stop_event=None):
    """Start daemon threads for Security, System, and PowerShell Event Log channels."""
    if not _PYWIN32_AVAILABLE:
        print(
            f"[WinEventLog] WARNING: pywin32 unavailable ({_IMPORT_ERR}); "
            "Windows Event Log collector disabled."
        )
        return []

    evt = stop_event or threading.Event()
    threads = []
    for channel, query in SUBSCRIPTIONS:
        t = threading.Thread(
            target=_subscribe_worker,
            args=(channel, query, evt),
            name=f"WinEventLog-{channel}",
            daemon=True,
        )
        t.start()
        threads.append(t)
    return threads
