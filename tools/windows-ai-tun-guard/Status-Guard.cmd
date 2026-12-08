@echo off
powershell -NoProfile -ExecutionPolicy Bypass -NoExit -File "%~dp0AiTunGuard.ps1" -Action status -UserProfilePath "%USERPROFILE%"
