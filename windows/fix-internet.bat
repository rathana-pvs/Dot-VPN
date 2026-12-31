@echo off
rem Emergency unblock: removes Dot VPN's lockdown firewall rules and turns lockdown off.
rem Use it only if the internet stays blocked and the app can't fix it.
powershell -NoProfile -Command "$p = Join-Path $env:APPDATA 'MyVPN\settings.json'; if (Test-Path $p) { $s = Get-Content $p -Raw | ConvertFrom-Json; $s.killswitch = $false; $s | ConvertTo-Json | Set-Content $p }"
powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -ArgumentList '-NoProfile -Command \"Get-NetFirewallRule -Group ''MyVPN Kill Switch'' -ErrorAction SilentlyContinue | Remove-NetFirewallRule; Remove-Item -Force -ErrorAction SilentlyContinue $env:ProgramData\MyVPN\blocked, $env:ProgramData\MyVPN\lockdown.json; Write-Host Internet unblocked.; Start-Sleep 3\"'"
