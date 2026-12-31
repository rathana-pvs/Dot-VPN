@echo off
rem One-time setup on Windows: installs what Dot VPN needs and puts a
rem shortcut on your Desktop. Needs Python 3.10+ from python.org
rem (tick "Add python.exe to PATH" when installing it).
setlocal
cd /d "%~dp0.."

where python >nul 2>nul || (
  echo Python isn't installed. Get it from https://www.python.org/downloads/
  pause & exit /b 1
)

echo Creating the app's Python environment...
python -m venv .venv-win || (pause & exit /b 1)
.venv-win\Scripts\python -m pip install --upgrade pip >nul
.venv-win\Scripts\pip install -r requirements.txt || (pause & exit /b 1)

echo Creating the icon...
.venv-win\Scripts\python myvpn.py --export-icons

echo Adding a Desktop shortcut...
powershell -NoProfile -Command ^
  "$s=(New-Object -ComObject WScript.Shell).CreateShortcut([Environment]::GetFolderPath('Desktop')+'\Dot VPN.lnk');" ^
  "$s.TargetPath='%CD%\.venv-win\Scripts\pythonw.exe';" ^
  "$s.Arguments='\"%CD%\myvpn.py\"';" ^
  "$s.WorkingDirectory='%CD%';" ^
  "$s.IconLocation='%CD%\assets\icon.ico';" ^
  "$s.Save()"

if not exist "%ProgramFiles%\Clash Verge\verge-mihomo.exe" if not exist "bin\mihomo.exe" (
  echo.
  echo NOTE: the mihomo engine wasn't found. Either install Clash Verge Rev for Windows,
  echo or download mihomo-windows-amd64 from github.com/MetaCubeX/mihomo/releases,
  echo rename it to mihomo.exe and put it in the "bin" folder here.
)
echo.
echo Done. Open "Dot VPN" from your Desktop.
pause
