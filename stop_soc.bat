@echo off
setlocal
cd /d "%~dp0"
set "SOC_ROOT=%~dp0"

echo [SOC-Lite] Stopping SOC-Lite processes only...
powershell -NoProfile -ExecutionPolicy Bypass -Command ^
  "$root = '%SOC_ROOT%'.TrimEnd('\').ToLower(); " ^
  "$pidFile = Join-Path $root 'soc_lite.pid'; " ^
  "$stopped = 0; " ^
  "if (Test-Path $pidFile) { " ^
  "  $rawPid = (Get-Content $pidFile -ErrorAction SilentlyContinue | Select-Object -First 1).Trim(); " ^
  "  if ($rawPid -match '^\d+$') { " ^
  "    $p = Get-CimInstance Win32_Process -Filter ('ProcessId=' + $rawPid) -ErrorAction SilentlyContinue; " ^
  "    if ($p -and ($p.CommandLine -like '*main.py*' -or ($p.ExecutablePath -and $p.ExecutablePath.ToLower().StartsWith($root)))) { " ^
  "      Stop-Process -Id ([int]$rawPid) -Force -ErrorAction SilentlyContinue; " ^
  "      Write-Host ('[SOC-Lite] Stopped PID ' + $rawPid); " ^
  "      $stopped++; " ^
  "    } " ^
  "  } " ^
  "  Remove-Item $pidFile -Force -ErrorAction SilentlyContinue; " ^
  "} " ^
  "$procs = Get-CimInstance Win32_Process -Filter \"Name='python.exe'\" -ErrorAction SilentlyContinue; " ^
  "foreach ($pr in $procs) { " ^
  "  $cmd = ($pr.CommandLine | Out-String).ToLower(); " ^
  "  $exe = ($pr.ExecutablePath | Out-String).ToLower(); " ^
  "  if (($exe.StartsWith($root) -and $cmd -like '*main.py*') -or $cmd.Contains((Join-Path $root 'main.py'))) { " ^
  "    Stop-Process -Id $pr.ProcessId -Force -ErrorAction SilentlyContinue; " ^
  "    Write-Host ('[SOC-Lite] Stopped SOC-Lite python process PID ' + $pr.ProcessId); " ^
  "    $stopped++; " ^
  "  } " ^
  "} " ^
  "if ($stopped -eq 0) { Write-Host '[SOC-Lite] No active SOC-Lite process found.' }"

exit /b 0
