@echo off
rem Started by the "NexusOrchestrator" scheduled task (see setup_windows_startup.ps1). Do not run it by hand
rem while the task is running: two servers would compete for the port.
rem
rem The console output of the PREVIOUS start is kept in logs\task_startup.previous.log and a new
rem logs\task_startup.log is begun on every start, so this file can no longer grow for the life of the
rem install. The server's own rotating log is logs\nexus_server.log.
cd /d "%~dp0"
if not exist "logs" mkdir "logs"
if exist "logs\task_startup.log" move /y "logs\task_startup.log" "logs\task_startup.previous.log" >nul 2>&1
".venv\Scripts\python.exe" "run.py" > "logs\task_startup.log" 2>&1
exit /b %ERRORLEVEL%
