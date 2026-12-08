@echo off
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -Wait -ArgumentList '-NoProfile -ExecutionPolicy Bypass -NoExit -File \"%~dp0AiTunGuard.ps1\" -Action enable -UserProfilePath \"%USERPROFILE%\"'"
