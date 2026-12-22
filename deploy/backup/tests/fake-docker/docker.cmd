@echo off
rem A stand-in for the docker CLI, for deploy/backup/tests only (TheHub #63504).
rem Put this folder first on PATH: PowerShell's `docker` and a .NET Process
rem started on the resolved `docker` command both land here.
pwsh -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0FakeDocker.ps1" %*
exit /b %ERRORLEVEL%
