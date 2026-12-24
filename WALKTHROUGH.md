# SOC-Lite Localhost Startup & Shutdown Walkthrough

This guide explains how to start, view, test, and stop **SOC-Lite** on **localhost only** (`127.0.0.1:5000`) without exposing the dashboard to external networks or interfering with other Python applications.

---

## 1. Localhost-Only Configuration

By default, [soc_config.json](file:///D:/project/SOC-Lite/soc_config.json) binds SOC-Lite strictly to loopback (`127.0.0.1`) on port `5000`:

```json
{
  "host": "127.0.0.1",
  "port": 5000,
  "monitored_folder": "C:\\Monitored_Folder"
}
```

- Keep `"host": "127.0.0.1"` so the web dashboard and REST APIs are reachable **only from this PC**.
- Never set `"host": "0.0.0.0"` on untrusted networks, because the web UI does not enforce login/RBAC.

---

## 2. How to Start SOC-Lite (Localhost Only)

### Option A: One-Click Batch Launcher (`start_soc.bat`)
1. Open `D:\project\SOC-Lite` in File Explorer or Terminal.
2. Double-click `start_soc.bat` (or right-click **Run as administrator** to enable `Security` Event Log monitoring for Event IDs `4624`, `4625`, and `1102`), or run in PowerShell/CMD:
   ```powershell
   cd D:\project\SOC-Lite
   .\start_soc.bat
   ```
3. Wait ~3 seconds — `start_soc.bat` launches `main.py` inside a dedicated window titled **SOC-Lite Security Operations Center** and automatically opens `http://127.0.0.1:5000` in your browser.

### Option B: Manual PowerShell Launch (Recommended for Live Console Output)
Open PowerShell (run as **Administrator** if you also want Windows `Security` Event Log monitoring):

```powershell
cd D:\project\SOC-Lite
.\.venv\Scripts\python.exe main.py
```

Once started, open your browser and visit:
- **http://127.0.0.1:5000**

To verify SOC-Lite is active:
- Check that `D:\project\SOC-Lite\soc_lite.pid` exists (contains the SOC-Lite server PID).
- Check `D:\project\SOC-Lite\soc_lite.log` or the **System Logs** tab in the dashboard UI.

---

## 3. How to Stop SOC-Lite Safely

### Option A: Targeted Shutdown Script (`stop_soc.bat`)
Double-click `stop_soc.bat` or run from PowerShell/CMD:

```powershell
cd D:\project\SOC-Lite
.\stop_soc.bat
```

`stop_soc.bat` reads `soc_lite.pid` and verifies the exact process executable/command line (`main.py` inside `D:\project\SOC-Lite`) before terminating it—other Python processes on your PC are left untouched.

### Option B: Keyboard Interrupt (If Started Manually in Terminal)
Click inside the PowerShell window running `main.py` and press **`Ctrl + C`**. This triggers clean shutdown and removes `soc_lite.pid`.

### Option C: Targeted PowerShell Shutdown by PID File
If needed, stop only the PID recorded in `soc_lite.pid`:

```powershell
$pidFile = "D:\project\SOC-Lite\soc_lite.pid"
if (Test-Path $pidFile) {
  $socPid = [int](Get-Content $pidFile -First 1)
  Stop-Process -Id $socPid -Force
  Remove-Item $pidFile -Force
}
```

---

## 4. Optional Local Demos & Database Maintenance

While the server is running on `http://127.0.0.1:5000`, you can test detection pipelines safely on localhost:

- **Brute-Force Escalation Demo** (6 simulated failed logins → `HIGH` `BRUTE_FORCE_ATTEMPT` on attempt 5):
  ```powershell
  cd D:\project\SOC-Lite
  .\.venv\Scripts\python.exe demo_bruteforce.py
  ```
- **Seed Sample USB & File Transfer Telemetry** (without plugging in a physical USB drive):
  ```powershell
  cd D:\project\SOC-Lite
  .\.venv\Scripts\python.exe seed_demo_data.py
  ```
- **Backup & Verify SQLite Database**:
  ```powershell
  cd D:\project\SOC-Lite
  .\.venv\Scripts\python.exe database.py --backup
  .\.venv\Scripts\python.exe database.py --verify
  ```

---

## 5. Troubleshooting

- **Port `5000` already in use**: Run `.\stop_soc.bat` first to ensure no earlier SOC-Lite instance is still listening on `127.0.0.1:5000`.
- **`Access denied on 'Security' channel` in logs**: Start PowerShell or `start_soc.bat` **as Administrator** so Windows allows `EvtSubscribe` on the `Security` channel.
- **File Integrity folder fallback**: If `C:\Monitored_Folder` does not exist or is not writable, SOC-Lite automatically falls back to `%USERPROFILE%\Monitored_Folder` or `D:\project\SOC-Lite\Monitored_Folder`. Check `soc_lite.log` for the `[FileMonitor] Watching directory:` line to see the active path.
