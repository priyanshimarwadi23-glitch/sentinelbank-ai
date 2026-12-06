@echo off
cd /d "%~dp0"
echo Stopping any old SentinelBank server instance...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'python.exe' -and $_.CommandLine -like '*app.py*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }" >nul 2>&1
echo Starting SentinelBank AI on http://127.0.0.1:5000 ...
start "" /min cmd /c "timeout /t 2 >nul && start http://127.0.0.1:5000"
.\.venv\Scripts\python.exe app.py
pause
