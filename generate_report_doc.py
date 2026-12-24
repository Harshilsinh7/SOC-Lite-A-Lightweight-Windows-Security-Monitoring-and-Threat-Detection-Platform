"""Generate SOC_Lite_Minor_Project_Report.docx using python-docx."""

import os
import sys

from docx import Document
from docx.shared import Pt

sys.path.append(os.path.dirname(os.path.abspath(__file__)))

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
OUTPUT_DOCX = os.path.join(BASE_DIR, "SOC_Lite_Minor_Project_Report.docx")


def build_report(output_path=OUTPUT_DOCX):
    """Create a structured Word document describing SOC-Lite architecture and features."""
    doc = Document()
    style = doc.styles["Normal"]
    style.font.name = "Calibri"
    style.font.size = Pt(11)

    doc.add_heading("SOC-Lite: Host-Based Security Operations Center & SIEM", level=0)
    doc.add_paragraph(
        "SOC-Lite is a lightweight host-based Security Operations Center (SOC) and "
        "Security Information and Event Management (SIEM) platform built for Windows "
        "endpoints with authenticated remote Ubuntu/Linux telemetry ingestion."
    )

    doc.add_heading("1. System Architecture", level=1)
    components = [
        ("Orchestrator (main.py)", "Initializes SQLite schema, unified logging, daemon collectors, and the Flask web server."),
        ("Detection Engine (engine/detection_engine.py)", "Implements sliding-window brute-force correlation, tiered PowerShell analysis, service tampering detection, FIM scoring, and MITRE ATT&CK mapping."),
        ("Windows Event Log Collector (collectors/win_event_log.py)", "Real-time Win32 EvtSubscribe monitoring of Security (4624, 4625, 1102), System (104, 7036, 7040), and PowerShell/Operational (4104)."),
        ("Process Monitor (monitors/process_monitor.py)", "0.5-second psutil poller flagging Office-to-shell/script spawns, cmd-to-PowerShell chains, and suspicious PowerShell command lines."),
        ("File Integrity Monitor (monitors/file_monitor.py)", "Watchdog observer watching C:\\Monitored_Folder (with local fallbacks) for file creation, modification, and deletion."),
        ("USB & Exfiltration Monitor (monitors/usb_monitor.py)", "WMI Win32_VolumeChangeEvent listener paired with Watchdog recursive USB transfer monitoring, SHA-256 hashing (<=50 MB), and bulk transfer detection."),
        ("Endpoint Health Auditor (health_checker/system_health.py)", "Audits Windows Defender, Windows Firewall profiles, and Windows Update settings every 30 seconds."),
        ("Linux Telemetry Agent & Receiver (linux_agent/soc_agent.py, collectors/linux_event_receiver.py)", "Pre-filters Ubuntu syslog/journald events with 22 rules and transmits authenticated Bearer-token JSON batches."),
        ("Web Dashboard & API (app.py, templates/index.html)", "Bootstrap 5 + Chart.js interface polling REST APIs for alerts, health metrics, USB telemetry, and Linux endpoint monitoring."),
    ]
    for title, desc in components:
        p = doc.add_paragraph(style="List Bullet")
        p.add_run(f"{title}: ").bold = True
        p.add_run(desc)

    doc.add_heading("2. MITRE ATT&CK Coverage", level=1)
    mitre_rows = [
        ("T1110.001", "Brute Force: Password Guessing", "5+ failed Windows (4625) or SSH logins within 300s"),
        ("T1078", "Valid Accounts", "Individual failed logons and root SSH logins"),
        ("T1059.001", "Command & Scripting Interpreter: PowerShell", "Encoded commands, Defender tampering, bypass, downloaders"),
        ("T1059 / T1059.004", "Command Execution / Unix Shell", "Office spawning script/shell; netcat/curl pipe shells on Linux"),
        ("T1070.001", "Clear Windows Event Logs", "Security (1102) and System (104) log clearing"),
        ("T1562.001", "Disable or Modify Tools", "Critical security services stopped/disabled; ufw/systemctl stop"),
        ("T1052.001", "Exfiltration over USB", "USB device insertion/removal and sensitive/executable/bulk transfers"),
        ("T1565", "Data Manipulation", "Monitored folder File Integrity Monitoring alerts"),
    ]
    table = doc.add_table(rows=1, cols=3)
    table.style = "Table Grid"
    hdr = table.rows[0].cells
    hdr[0].text = "Technique ID"
    hdr[1].text = "MITRE Technique"
    hdr[2].text = "SOC-Lite Detection Trigger"
    for tid, name, trigger in mitre_rows:
        row = table.add_row().cells
        row[0].text = tid
        row[1].text = name
        row[2].text = trigger

    doc.add_heading("3. SQLite Database Tables", level=1)
    for tbl in (
        "alerts — Unified Windows and Linux security alerts with severity and MITRE ID",
        "system_health — Periodic Windows Defender, Firewall, and Update snapshots",
        "usb_logs — Legacy USB device summary log",
        "usb_events — WMI hardware metadata (vendor, model, serial, drive letter)",
        "file_transfer_events — USB file transfer audit with SHA-256 hashes and detection rules",
        "linux_events — Remote Linux syslog/journald events",
    ):
        doc.add_paragraph(tbl, style="List Bullet")

    doc.save(output_path)
    print(f"Report generated: {output_path}")
    return output_path


if __name__ == "__main__":
    build_report()
