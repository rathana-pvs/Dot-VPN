#!/bin/sh
# Emergency unblock: turns off Dot VPN's lockdown (also at boot), DNS redirect
# and tunnel. Use it if the internet stays blocked and the app can't fix it.
# Lockdown stays off until you turn it on again in the app.
cd "$(dirname "$(readlink -f "$0")")" || exit 1
# Turn lockdown off in the app's settings too, or it comes back next launch.
/usr/bin/python3 -c "
import json, os
p = os.path.join(os.environ.get('XDG_CONFIG_HOME', os.path.expanduser('~/.config')), 'myvpn', 'settings.json')
try:
    s = json.load(open(p)); s['killswitch'] = False; json.dump(s, open(p, 'w'), indent=2)
except (OSError, ValueError):
    pass"
sudo /usr/bin/python3 -c "
import myvpn_helper as h
h.killswitch_off(); h.linux_dns_redirect(False); h.linux_cleanup_network()
h.linux_boot_service(False)
st = h.load_state(); st['on'] = False; h.save_state(**st)
print('Internet unblocked. Lockdown is off.')"
