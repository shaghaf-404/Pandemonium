@echo off
rem Start the whole Blue system. Arguments pass through, e.g. run-blue.bat -Profile demo
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run-blue.ps1" %*
if errorlevel 1 pause
