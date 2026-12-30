; Inno Setup script for Dot VPN. Build the exe first (build-exe.bat), then
; run build-installer.bat. Output: dist\DotVPNSetup.exe

#define AppName "Dot VPN"
#ifndef AppVersion
  #define AppVersion "1.0.0"
#endif

[Setup]
; Keep this AppId the same forever: it is how upgrades find the old install.
AppId={{6F2C1E4A-9B7D-4E3A-8C51-D07A2B9E4F13}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Dot VPN
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableDirPage=yes
DisableReadyPage=yes
; The app runs as admin, so it must live where only admins can write.
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=DotVPNSetup
SetupIconFile=..\assets\icon.ico
UninstallDisplayIcon={app}\DotVPN.exe
UninstallDisplayName={#AppName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=force
RestartApplications=no

[Tasks]
Name: "desktopicon"; Description: "Create a &Desktop shortcut"; GroupDescription: "Shortcuts:"

[InstallDelete]
; Remove the previous version's libraries so old files don't mix with new ones.
Type: filesandordirs; Name: "{app}\_internal"

[Files]
Source: "..\dist\DotVPN\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\{#AppName}"; Filename: "{app}\DotVPN.exe"
Name: "{group}\Turn off lockdown (fix internet)"; Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -WindowStyle Hidden -Command ""Get-NetFirewallRule -Group 'MyVPN Kill Switch' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"""; \
  IconFilename: "{app}\DotVPN.exe"
Name: "{group}\Uninstall {#AppName}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\DotVPN.exe"; Tasks: desktopicon

[Run]
; shellexec lets Windows show the app's own admin prompt.
Filename: "{app}\DotVPN.exe"; Description: "Open {#AppName}"; Flags: postinstall nowait shellexec skipifsilent

[UninstallRun]
; Close the app, then remove the lockdown firewall rules so the PC
; isn't left without internet once the app is gone.
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM DotVPN.exe /T"; Flags: runhidden; RunOnceId: "CloseApp"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM mihomo.exe /T"; Flags: runhidden; RunOnceId: "CloseEngine"
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; \
  Parameters: "-NoProfile -Command ""Get-NetFirewallRule -Group 'MyVPN Kill Switch' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"""; \
  Flags: runhidden; RunOnceId: "RemoveLockdown"
