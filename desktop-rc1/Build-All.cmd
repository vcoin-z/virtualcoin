@echo off
setlocal EnableExtensions DisableDelayedExpansion
set "runtime=%USERPROFILE%\VC7Build\b7-mfti06kt\env\Scripts\python.exe"
if not exist "%runtime%" (
  echo [STOP] Original PC1 Python 3.12 environment missing.
  exit /b 1
)
"%runtime%" -I -B -S -u "%~dp0pc1.py"
exit /b %ERRORLEVEL%
