@echo off
setlocal
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Sync-VergeScript.ps1" -Action rollback -ConfirmActivation
set "ERR=%ERRORLEVEL%"
echo.
if "%ERR%"=="0" (
  echo [DONE] Completed. Check the status above.
) else (
  echo [FAILED] Inspect the error and verify the active profile before continuing.
)
pause
exit /b %ERR%
