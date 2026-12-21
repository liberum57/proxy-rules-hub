@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Sync-VergeScript.ps1" -Action rollback
set "ERR=%ERRORLEVEL%"
echo.
if "%ERR%"=="0" (
  echo [DONE] Rollback finished. Click Reactivate Profile in Clash Verge Rev to reload the restored version.
) else (
  echo [FAILED] Rollback did not complete.
)
pause
exit /b %ERR%
