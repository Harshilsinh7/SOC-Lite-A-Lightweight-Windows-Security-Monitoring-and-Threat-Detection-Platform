# SOC-Lite — Host-Based Security Operations Center & SIEM

SOC-Lite is a lightweight Host-Based Security Operations Center (SOC) / SIEM platform for Windows endpoints with authenticated remote Linux/Ubuntu telemetry support.

## Architecture

- **`main.py`** — Orchestrator launching all background collectors, monitors, health checker, and Flask server.
- **`app.py`** — Flask web application and REST API endpoints (`/`, `/api/alerts`, `/api/alerts/filter`, `/api/health`, `/api/stats`, `/api/logs`, `/api/usb`, `/api/usb/transfers`, `/api/usb/stats`, `/api/linux/logs`, `/api/linux/events`, `/api/linux/stats`).
- **`database.py`** — SQLite schema (`alerts`, `system_health`, `usb_logs`, `usb_events`, `file_transfer_events`, `linux_events`), safe column migrations, query helpers, and online backup/restore CLI (`--backup`, `--restore`, `--verify`).
- **`logger.py`** — Intercepts stdout/stderr to both console and `soc_lite.log`, silencing noisy Werkzeug HTTP polling logs.
- **`engine/detection_engine.py`** — Sliding-window brute-force correlation (5 failures in 300s), tiered PowerShell inspection, FIM risk scoring, USB escalation, and MITRE ATT&CK mappings.
- **`collectors/win_event_log.py`** — Real-time Win32 `EvtSubscribe` collector for `Security` (4624, 4625, 1102), `System` (104, 7036, 7040), and `Microsoft-Windows-PowerShell/Operational` (4104).
- **`collectors/linux_event_receiver.py`** — Fail-closed Bearer token validator, Linux brute-force tracker, and dual-table persister (`linux_events` + `alerts`).
- **`health_checker/system_health.py`** — Audits Windows Defender, Windows Firewall, and Windows AutoUpdate every 30s.
- **`monitors/usb_monitor.py`** — WMI `Win32_VolumeChangeEvent` monitor + Watchdog USB file transfer analyzer (SHA-256 hashing up to 50 MB, executable/sensitive/archive/bulk rules).
- **`monitors/file_monitor.py`** — Watchdog File Integrity Monitor on `C:\Monitored_Folder` (with user/local fallback).
- **`monitors/process_monitor.py`** — `psutil` 0.5s poller detecting Office-to-shell/script spawns, `cmd -> powershell` chains, and suspicious PowerShell CLI arguments.
- **`linux_agent/soc_agent.py`** — Standalone Ubuntu/Linux log tailer + `journalctl` streamer with 22 detection rules and batched HTTP retries.
- **`templates/index.html`** — Bootstrap 5 + Chart.js dashboard.

## Setup (Windows Target PC)

1. Create and activate the virtual environment:
   ```powershell
   python -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.lock
   ```
2. Configure machine-specific settings in `soc_config.json` (copied from `soc_config.example.json`) or set `SOC_AGENT_TOKEN` in your environment:
   ```powershell
   $env:SOC_AGENT_TOKEN = "<YOUR_STRONG_RANDOM_TOKEN>"
   ```
3. In an **elevated Administrator PowerShell** prompt, enable PowerShell Script Block Logging (`4104`) and Security Audit policies (`4624`/`4625`/`1102`):
   ```powershell
   New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
   Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name "EnableScriptBlockLogging" -Value 1 -Type DWord
   auditpol /set /subcategory:"Logon" /success:enable /failure:enable
   auditpol /set /subcategory:"Audit Policy Change" /success:enable /failure:enable
   ```
4. Launch SOC-Lite (Administrator recommended for the `Security` Event Log channel):
   ```powershell
   .\.venv\Scripts\python.exe main.py
   ```
   Open `http://127.0.0.1:5000`.

## Security Notes

- The dashboard binds to `127.0.0.1:5000` by default and does not provide user login/RBAC. Only bind to `0.0.0.0` behind a trusted LAN firewall or TLS reverse proxy.
- `/api/linux/logs` fails closed (HTTP `401`) unless `SOC_AGENT_TOKEN` is configured via environment variable or `soc_config.json`.
- `stop_soc.bat` targets only SOC-Lite's own PID/process command line (`main.py`) so unrelated Python applications are never terminated.

## Database Backup & Restore

```powershell
.\.venv\Scripts\python.exe database.py --backup
.\.venv\Scripts\python.exe database.py --verify
.\.venv\Scripts\python.exe database.py --restore backups\soc_lite_backup_YYYYMMDD_HHMMSS.db
```
