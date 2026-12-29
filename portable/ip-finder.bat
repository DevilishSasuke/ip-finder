@echo off
setlocal

for %%I in ("%~dp0..") do set "IP_FINDER_HOME=%%~fI"

set "IP_FINDER_PYTHON=python"
if exist "%IP_FINDER_HOME%\.venv\Scripts\python.exe" set "IP_FINDER_PYTHON=%IP_FINDER_HOME%\.venv\Scripts\python.exe"

"%IP_FINDER_PYTHON%" -m ip_finder %*
exit /b %ERRORLEVEL%
