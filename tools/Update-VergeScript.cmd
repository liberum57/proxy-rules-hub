@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Sync-VergeScript.ps1" -Action update
set "ERR=%ERRORLEVEL%"
echo.
if "%ERR%"=="0" (
  echo [DONE] Script file synced. Remember to click Reactivate Profile in Clash Verge Rev if updated.
) else (
  echo [FAILED] Update aborted safely. Your existing Script.js was NOT modified.
)
pause
exit /b %ERR%
