@echo off
rem GadgetLens setup - double-click this file. Safe to run again (repairs and upgrades).
rem Options pass straight through, e.g.:  Setup.cmd -Doctor   or   Setup.cmd -Uninstall
setlocal
title GadgetLens setup
if not exist "%~dp0install.ps1" (
  echo.
  echo  The setup files are not next to Setup.cmd.
  echo  Close this window, right-click the GadgetLens zip, choose "Extract All",
  echo  then open the extracted folder and double-click Setup.cmd again.
  echo.
  pause
  exit /b 1
)
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0install.ps1" %*
set "rc=%ERRORLEVEL%"
echo.
pause
exit /b %rc%
