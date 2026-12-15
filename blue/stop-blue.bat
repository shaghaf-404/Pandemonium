@echo off
rem Stop everything run-blue started.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0stop-blue.ps1" %*
if errorlevel 1 pause
