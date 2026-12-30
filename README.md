# Dot VPN

A one-button app that sends **all** of your PC's traffic through your SOCKS5
proxy (for example Decodo), with an optional always-on lockdown so your real IP never leaks.
Works on **Linux** and **Windows**.

## Use it

1. Open **Dot VPN** (Desktop icon or app menu).
2. The first time, Settings opens: enter the proxy host, port, username and
   password. Press **Test proxy** to check it, then **Save**.
3. Press the big **Connect** button.
   - Linux asks for your password once (needed to route all traffic).
   - Windows asks "Allow this app to make changes?" when the app opens.
4. Check that "Your IP" shows the proxy's IP. Done.

Closing the window keeps it running in the tray (top bar). Right-click the
tray icon to quit.

> Quit Clash Verge (or turn off its TUN mode) while using Dot VPN. Two
> tunnels at once will fight each other.

## Always-on lockdown

Lockdown is **off** by default. Turn it on with the switch in the window
or in Settings.

When **Lockdown** is on, your PC has **no internet at all unless the VPN is
connected**, so your real IP can never leak:

- before you press Connect (the app blocks as soon as it opens),
- after you press Disconnect or Quit,
- if the connection drops (engine crash, proxy down, the app crashes),
- after a reboot (Linux: a small boot service, `myvpn-lockdown.service`,
  blocks before the network starts; Windows: the firewall rules stay).

Your local network (router, printer) and the proxy server itself still work.
It covers all apps, DNS, IPv6, Docker/VMs (Linux).

To use the internet **without** the VPN, turn Lockdown off (the switch in the
window, or **Turn off lockdown**). With Lockdown off, nothing is blocked.

If the proxy is down or your password changed, you'll have no internet until
you fix the settings or turn Lockdown off. The proxy's address is remembered
from the last time it was looked up, because lookups are blocked during
lockdown. If the provider moves the server, turn Lockdown off and on again.

If the internet ever stays blocked and the app can't fix it:
- Linux: run `./fix-internet.sh` (this also turns lockdown off at boot)
- Windows: double-click `windows\fix-internet.bat`

## Linux install (.deb, Ubuntu/Debian)

```sh
sudo apt install ./dotvpn_1.0.0_amd64.deb
```

Then open **Dot VPN** from the app menu (or run `dotvpn`). The package
includes Python, Qt and the mihomo engine, so nothing else is needed.
Emergency unblock after installing: `dotvpn-fix-internet`.
Uninstalling (`sudo apt remove dotvpn`) stops the tunnel and turns lockdown
off, also at boot.

To build the package yourself: set up `.venv` with `requirements.txt`, put
the mihomo engine at `bin/mihomo`, then run `linux/build-deb.sh [version]`.
Output: `dist/dotvpn_<version>_amd64.deb`.

## Windows setup

1. Install Python 3.10+ from python.org (tick "Add python.exe to PATH").
2. Install Clash Verge Rev for Windows (for the mihomo engine), **or** put
   `mihomo.exe` in a `bin` folder next to `myvpn.py`.
3. Copy this whole folder to the Windows PC (without `.venv`) and
   double-click `windows\setup-windows.bat`. It adds a Desktop shortcut.
4. Optional: `windows\build-exe.bat` builds a standalone `DotVPN.exe`.
5. Optional: `windows\build-installer.bat` then builds `dist\DotVPNSetup.exe`,
   an installer for other PCs (needs [Inno Setup](https://jrsoftware.org/isdl.php)).
   It installs to Program Files, adds Start menu shortcuts, and its uninstaller
   removes the lockdown firewall rules.

## Files

| File | What it does |
|---|---|
| `myvpn.py` | The app window, tray icon and settings |
| `myvpn_helper.py` | Runs with admin rights: starts the mihomo tunnel and the lockdown firewall |
| `fix-internet.sh`, `windows/fix-internet.bat` | Emergency unblock |
| `windows/setup-windows.bat` | Windows one-time setup |

Settings: `~/.config/myvpn/` (Linux), `%APPDATA%\MyVPN` (Windows).
The password is stored in the system keyring / Windows Credential Manager.
Engine log after an error: `engine.log` in the settings folder.

## Limits (compared with ExpressVPN)

- SOCKS5 isn't encrypted between your PC and the proxy. HTTPS websites
  are still encrypted, but your ISP can see which sites you visit.
- UDP (voice/video calls, some games) may not work; calls usually fall
  back to TCP with lower quality.
