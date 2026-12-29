@echo off
setlocal

for %%I in ("%~dp0..") do set "IP_FINDER_HOME=%%~fI"
call "%~dp0ip-finder.bat" install-browser %*
exit /b %ERRORLEVEL%
