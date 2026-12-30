@echo off
rem Builds dist\DotVPNSetup.exe from dist\DotVPN (run build-exe.bat first).
rem Needs Inno Setup 6 or 7: https://jrsoftware.org/isdl.php
setlocal
cd /d "%~dp0.."

if not exist dist\DotVPN\DotVPN.exe (
  echo dist\DotVPN\DotVPN.exe not found. Run windows\build-exe.bat first.
  pause & exit /b 1
)
if not exist dist\DotVPN\bin\mihomo.exe (
  echo WARNING: dist\DotVPN\bin\mihomo.exe is missing. The installed app will
  echo need Clash Verge Rev to connect.
)

set "ISCC="
for %%V in (7 6) do for %%D in ("%ProgramFiles%" "%ProgramFiles(x86)%" "%LOCALAPPDATA%\Programs") do (
  if not defined ISCC if exist "%%~D\Inno Setup %%V\ISCC.exe" set "ISCC=%%~D\Inno Setup %%V\ISCC.exe"
)
if not defined ISCC (
  echo Inno Setup isn't installed. Get it from https://jrsoftware.org/isdl.php
  pause & exit /b 1
)

"%ISCC%" windows\installer.iss || (pause & exit /b 1)
echo.
echo Built dist\DotVPNSetup.exe
pause
