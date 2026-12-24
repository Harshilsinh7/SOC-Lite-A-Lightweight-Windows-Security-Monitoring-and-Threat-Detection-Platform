@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo [SOC-Lite] Checking Python virtual environment...
if not exist ".venv\Scripts\python.exe" (
    echo [SOC-Lite] Creating .venv...
    python -m venv .venv
    if errorlevel 1 (
        echo [SOC-Lite] ERROR: Failed to create virtual environment.
        pause
        exit /b 1
    )
    ".venv\Scripts\python.exe" -m pip install --upgrade pip
    if exist "requirements.lock" (
        ".venv\Scripts\pip.exe" install -r requirements.lock
    ) else (
        ".venv\Scripts\pip.exe" install -r requirements.txt
    )
)

if not exist "soc_config.json" (
    echo [SOC-Lite] Generating machine-specific soc_config.json with random token...
    ".venv\Scripts\python.exe" -c "import json, secrets; cfg={'host':'127.0.0.1','port':5000,'allowed_monitored_folder':r'D:\soc','soc_agent_token':secrets.token_urlsafe(32),'allowed_agent_ips':[],'db_path':'soc_lite.db','log_file':'soc_lite.log'}; open('soc_config.json','w',encoding='utf-8').write(json.dumps(cfg,indent=2))"
)

echo [SOC-Lite] Starting SOC-Lite Security Operations Center...
start "SOC-Lite Security Operations Center" "%~dp0.venv\Scripts\python.exe" "%~dp0main.py"

timeout /t 3 /nobreak >nul
echo [SOC-Lite] Opening dashboard at http://127.0.0.1:5000
start "" http://127.0.0.1:5000
exit /b 0
