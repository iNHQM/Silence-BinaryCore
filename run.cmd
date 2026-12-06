@echo off
setlocal
cd /d "%~dp0"
if not exist "build\Release\BinaryCore.exe" (
  echo Build first using build.cmd
  exit /b 1
)
"build\Release\BinaryCore.exe" %*
exit /b %errorlevel%
