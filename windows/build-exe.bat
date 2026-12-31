@echo off
rem Optional: build a standalone DotVPN.exe (no Python needed on the PC that
rem runs it). Run setup-windows.bat first. Output: dist\DotVPN\DotVPN.exe
setlocal
cd /d "%~dp0.."
.venv-win\Scripts\pip install pyinstaller || (pause & exit /b 1)
.venv-win\Scripts\pyinstaller --noconfirm --windowed --uac-admin --name DotVPN ^
  --icon assets\icon.ico --hidden-import myvpn_helper myvpn.py
if exist bin xcopy /e /i /y bin dist\DotVPN\bin >nul
echo.
echo Built dist\DotVPN\DotVPN.exe  (put mihomo.exe in dist\DotVPN\bin if you don't use Clash Verge)
pause
