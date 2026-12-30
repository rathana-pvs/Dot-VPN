#!/usr/bin/env python3
"""Dot VPN admin helper (Linux and Windows).

The GUI starts this with admin rights (pkexec on Linux, UAC on Windows). It
runs the mihomo tunnel engine and the lockdown firewall. It talks to the
GUI with one JSON object per line on stdin/stdout:

  GUI -> helper   {"cmd": "start", "host", "port", "user", "pass", "killswitch"}
                  {"cmd": "stop"}            disconnect (lockdown, if on, keeps blocking)
                  {"cmd": "lockdown", "on": true|false, "host", "port"}
                  {"cmd": "quit"}            app closed on purpose
  helper -> GUI   {"event": "ready" | "started" | "stopped" | "crashed" | "lockdown"
                   | "error" | "log", ...}

Lockdown ("killswitch" in the settings): while it is on, the internet is
blocked whenever the tunnel is not up, even after Disconnect, Quit or a
reboot. Only the proxy server and your local network can be reached. The
choice is saved in STATE_DIR, and on Linux a small boot service applies the
block before the network starts. Windows Firewall rules survive reboots by
themselves.

  myvpn_helper.py --boot     (boot service) apply the saved lockdown, then exit

Uses only the Python standard library, so it runs with the system Python.
The proxy password is kept in memory; the engine's config file is deleted as
soon as the tunnel is up.
"""
import base64
import ipaddress
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time

IS_WIN = os.name == "nt"
TUN_DEV = "myvpn0"
APP_DIR = os.path.dirname(sys.executable if getattr(sys, "frozen", False) else os.path.abspath(__file__))
if IS_WIN:
    RUN_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "MyVPN")
    BLOCK_MARKER = os.path.join(RUN_DIR, "blocked")
    NO_WINDOW = 0x08000000  # CREATE_NO_WINDOW
else:
    RUN_DIR = os.environ.get("MYVPN_TEST_RUN_DIR", "/run/myvpn")  # override only for tests
    BLOCK_MARKER = RUN_DIR + "-blocked"
    NO_WINDOW = 0
# Survives reboots (RUN_DIR on Linux is wiped at boot). No password in here.
STATE_DIR = RUN_DIR if IS_WIN else os.environ.get("MYVPN_TEST_STATE_DIR", "/var/lib/myvpn")
STATE_FILE = os.path.join(STATE_DIR, "lockdown.json")
BOOT_UNIT = "/etc/systemd/system/myvpn-lockdown.service"
BOOT_HELPER = "/usr/local/lib/myvpn/myvpn_helper.py"  # root-owned copy run at boot
DNS_PORT = 1053
ROUTE_TABLE = 2122
RULE_INDEX = 9100
LAN_V4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16"]
# Tailscale's own addresses. Traffic to your tailnet stays out of the tunnel
# and the lockdown block (it is already encrypted by Tailscale and only goes
# to your own devices), so Tailscale keeps working next to Dot VPN.
TAILSCALE_V4 = ["100.64.0.0/10"]
TAILSCALE_V6 = ["fd7a:115c:a1e0::/48"]

_out_lock = threading.Lock()


def free_local_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def emit(event, **data):
    data["event"] = event
    with _out_lock:
        sys.stdout.write(json.dumps(data) + "\n")
        sys.stdout.flush()


def run(args, stdin=None):
    return subprocess.run(args, input=stdin, text=True, capture_output=True,
                          creationflags=NO_WINDOW)


def is_admin():
    if IS_WIN:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    return os.geteuid() == 0


def find_mihomo():
    if IS_WIN:
        pf = os.environ.get("ProgramFiles", r"C:\Program Files")
        candidates = [
            os.path.join(APP_DIR, "bin", "mihomo.exe"),
            os.path.join(pf, "Clash Verge", "verge-mihomo.exe"),
            os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs", "Clash Verge", "verge-mihomo.exe"),
        ]
        name = "mihomo.exe"
    else:
        candidates = [os.path.join(APP_DIR, "bin", "mihomo"), "/usr/bin/verge-mihomo",
                      "/usr/bin/mihomo", "/usr/local/bin/mihomo"]
        name = "mihomo"
    for path in candidates:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return shutil.which(name)


def write_marker():
    os.makedirs(os.path.dirname(BLOCK_MARKER), exist_ok=True)
    with open(BLOCK_MARKER, "w") as f:
        f.write("blocked\n")
    if not IS_WIN:
        os.chmod(BLOCK_MARKER, 0o644)  # readable by the (non-admin) app


def remove_marker():
    if os.path.exists(BLOCK_MARKER):
        os.remove(BLOCK_MARKER)


def load_state():
    try:
        with open(STATE_FILE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(**state):
    os.makedirs(STATE_DIR, exist_ok=True)
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w") as f:
        json.dump(state, f)
    os.replace(tmp, STATE_FILE)


# ============================================================ Linux firewall

NFT = shutil.which("nft") or "/usr/sbin/nft"
NFT_KS = "myvpn_killswitch"
NFT_DNS = "myvpn_dns"


def nft_apply(table, family, body):
    """Replace a table in ONE transaction, so there is never a gap."""
    script = (f"table {family} {table} {{}}\ndelete table {family} {table}\n"
              f"table {family} {table} {{\n{body}\n}}\n")
    res = run([NFT, "-f", "-"], stdin=script)
    if res.returncode != 0:
        raise RuntimeError("Firewall error: " + res.stderr.strip())


def linux_killswitch_on(proxy_ips, port):
    v4 = [ip for ip in proxy_ips if ":" not in ip]
    lan = ", ".join(LAN_V4)
    body = f"""
  chain out {{
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    oifname "{TUN_DEV}" accept
    {f"ip daddr {{ {', '.join(v4)} }} tcp dport {int(port)} accept" if v4 else ""}
    udp sport 68 udp dport 67 accept
    udp dport 53 drop
    tcp dport 53 drop
    ip daddr {{ {lan} }} accept
    ip daddr {{ {", ".join(TAILSCALE_V4)} }} accept
    ip6 daddr {{ {", ".join(TAILSCALE_V6)} }} accept
    ip6 daddr fe80::/10 accept
    icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert, nd-router-solicit }} accept
  }}
  chain routed {{
    type filter hook forward priority 0; policy accept;
    oifname "{TUN_DEV}" accept
    iifname "{TUN_DEV}" accept
    ip daddr {{ {lan} }} accept
    ip6 daddr {{ fe80::/10, fc00::/7 }} accept
    drop
  }}"""
    nft_apply(NFT_KS, "inet", body)


def linux_killswitch_off():
    run([NFT, "delete", "table", "inet", NFT_KS])


def linux_killswitch_active():
    return run([NFT, "list", "table", "inet", NFT_KS]).returncode == 0


def linux_dns_redirect(on):
    """Send every DNS question (even ones to your router) to the engine,
    which answers through the proxy. Stops DNS leaks to your ISP."""
    if not on:
        run([NFT, "delete", "table", "ip", NFT_DNS])
        run([NFT, "delete", "table", "ip6", NFT_DNS])
        return
    nft_apply(NFT_DNS, "ip", f"""
  chain out {{
    type nat hook output priority -100;
    oifname "lo" return
    udp dport 53 redirect to :{DNS_PORT}
    tcp dport 53 redirect to :{DNS_PORT}
  }}""")
    nft_apply(NFT_DNS, "ip6", """
  chain out {
    type filter hook output priority 0;
    oifname "lo" return
    udp dport 53 drop
    tcp dport 53 drop
  }""")


def linux_cleanup_network():
    """Remove a tunnel and routing rules left behind by an engine that was
    killed or crashed. Only touches Dot VPN's own device, table and rules."""
    ip = shutil.which("ip") or "/usr/sbin/ip"
    if os.path.exists(f"/sys/class/net/{TUN_DEV}") or run([ip, "link", "show", TUN_DEV]).returncode == 0:
        run([ip, "link", "delete", TUN_DEV])
    for fam in ("-4", "-6"):
        out = run([ip, fam, "rule", "show"]).stdout
        prios = {int(line.split(":")[0]) for line in out.splitlines()
                 if line.split(":")[0].isdigit()
                 and RULE_INDEX <= int(line.split(":")[0]) <= RULE_INDEX + 20}
        for prio in sorted(prios):
            for _ in range(10):  # several rules can share a priority
                if run([ip, fam, "rule", "del", "priority", str(prio)]).returncode != 0:
                    break
        run([ip, fam, "route", "flush", "table", str(ROUTE_TABLE)])


BOOT_UNIT_TEXT = f"""[Unit]
Description=Dot VPN lockdown (block the internet until the VPN connects)
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/python3 {BOOT_HELPER} --boot

[Install]
WantedBy=multi-user.target
"""


def linux_boot_service(on):
    """Install or remove the boot service that applies lockdown at startup."""
    systemctl = shutil.which("systemctl") or "/usr/bin/systemctl"
    if on:
        os.makedirs(os.path.dirname(BOOT_HELPER), mode=0o755, exist_ok=True)
        shutil.copyfile(os.path.abspath(__file__), BOOT_HELPER)
        os.chmod(BOOT_HELPER, 0o644)
        with open(BOOT_UNIT, "w") as f:
            f.write(BOOT_UNIT_TEXT)
        os.chmod(BOOT_UNIT, 0o644)
        run([systemctl, "daemon-reload"])
        res = run([systemctl, "enable", os.path.basename(BOOT_UNIT)])
        if res.returncode != 0:
            emit("log", line="Couldn't enable the boot lockdown: " + res.stderr.strip())
    else:
        if os.path.exists(BOOT_UNIT):
            run([systemctl, "disable", os.path.basename(BOOT_UNIT)])
            os.remove(BOOT_UNIT)
            run([systemctl, "daemon-reload"])
        if os.path.exists(BOOT_HELPER):
            os.remove(BOOT_HELPER)


# ========================================================== Windows firewall

WIN_GROUP = "MyVPN Kill Switch"


def powershell(script):
    # Not "-Command -" (stdin): there PowerShell silently drops multi-line
    # statements and still exits 0, so firewall rules were never created.
    # Ending with "exit 0" keeps ignored (SilentlyContinue) errors from
    # failing the call; errors under 'Stop' still exit 1 before reaching it.
    script = "$ProgressPreference = 'SilentlyContinue'\n" + script + "\nexit 0\n"
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    res = run(["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
               "-OutputFormat", "Text", "-EncodedCommand", encoded])
    if res.returncode != 0:
        raise RuntimeError("Windows Firewall error: " + _ps_error_text(res.stderr or res.stdout)[:300])
    return res.stdout


def _ps_error_text(text):
    """PowerShell writes errors as CLIXML when its output is redirected."""
    if not text.lstrip().startswith("#< CLIXML"):
        return text.strip()
    import re
    parts = re.findall(r'<S S="Error">(.*?)</S>', text, re.S)
    msg = "".join(parts).replace("_x000D_", "").replace("_x000A_", " ")
    msg = msg.replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&").replace("&apos;", "'")
    return " ".join(msg.split()) or text.strip()


def blocked_ranges(allowed, everything):
    """Everything except the allowed networks, as a list of CIDR strings."""
    remaining = [ipaddress.ip_network(everything)]
    for net in map(ipaddress.ip_network, allowed):
        nxt = []
        for r in remaining:
            if r.overlaps(net):
                if net.supernet_of(r):
                    continue
                nxt.extend(r.address_exclude(net))
            else:
                nxt.append(r)
        remaining = nxt
    return [str(n) for n in ipaddress.collapse_addresses(remaining)]


def win_killswitch_on(proxy_ips, port):
    """Windows Firewall *block* rules win over every allow rule other apps
    may have added. We block the real network cards (not the tunnel) for
    every internet address except the proxy server and your local network."""
    status = powershell("(Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Name -join ','").strip()
    if status:
        raise RuntimeError(f"Windows Firewall is off ({status}). Turn it on, or the kill switch can't work.")
    v4_allowed = LAN_V4 + TAILSCALE_V4 + ["127.0.0.0/8", "224.0.0.0/4", "255.255.255.255/32"]
    v4_allowed += [f"{ip}/32" for ip in proxy_ips if ":" not in ip]
    v6_allowed = ["::1/128", "fe80::/10", "ff00::/8"] + TAILSCALE_V6
    ranges = blocked_ranges(v4_allowed, "0.0.0.0/0") + blocked_ranges(v6_allowed, "::/0")
    addr = ",".join(f"'{r}'" for r in ranges)
    name = f"MyVPN block {int(time.time() * 1000)}"
    # Add the new rule first, then remove older ones: no unprotected moment.
    powershell(f"""
$ErrorActionPreference = 'Stop'
# Only adapters with an IP interface: the firewall rejects the whole rule
# ("interface was not found") if any name in the list has none.
$cards = @(Get-NetIPInterface | Where-Object {{ $_.InterfaceAlias -ne '{TUN_DEV}' }} |
  ForEach-Object {{ $_.InterfaceAlias }} | Sort-Object -Unique)
New-NetFirewallRule -DisplayName '{name}' -Name '{name}' -Group '{WIN_GROUP}' -Direction Outbound `
  -Action Block -Profile Any -InterfaceAlias $cards -RemoteAddress @({addr}) | Out-Null
Get-NetFirewallRule -Group '{WIN_GROUP}' -ErrorAction SilentlyContinue |
  Where-Object {{ $_.Name -ne '{name}' }} | Remove-NetFirewallRule
""")


def win_killswitch_off():
    try:
        powershell(f"Get-NetFirewallRule -Group '{WIN_GROUP}' -ErrorAction SilentlyContinue | Remove-NetFirewallRule")
    except RuntimeError:
        pass


def win_killswitch_active():
    try:
        out = powershell(f"@(Get-NetFirewallRule -Group '{WIN_GROUP}' -ErrorAction SilentlyContinue).Count")
        return out.strip() not in ("", "0")
    except RuntimeError:
        return False


# ================================================================ dispatch

def killswitch_on(proxy_ips, port):
    (win_killswitch_on if IS_WIN else linux_killswitch_on)(proxy_ips, port)
    write_marker()


def killswitch_off():
    (win_killswitch_off if IS_WIN else linux_killswitch_off)()
    remove_marker()


def killswitch_active():
    return (win_killswitch_active if IS_WIN else linux_killswitch_active)()


def tun_exists(check_slow=False):
    if not IS_WIN:
        return os.path.exists(f"/sys/class/net/{TUN_DEV}")
    if not check_slow:  # PowerShell is slow; only ask it now and then
        return False
    try:
        out = powershell(f"@(Get-NetAdapter -Name '{TUN_DEV}' -ErrorAction SilentlyContinue | "
                         "Where-Object Status -eq 'Up').Count")
        return out.strip() not in ("", "0")
    except RuntimeError:
        return False


# ================================================================== tunnel

class Tunnel:
    def __init__(self):
        self.proc = None
        self.expected_exit = False
        self.last_host = None
        self.last_ips = []
        self.port = None
        self.killswitch = False
        self.lock = threading.Lock()
        self.up = threading.Event()

    def resolve(self, host):
        try:
            ipaddress.ip_address(host)
            return [host]
        except ValueError:
            pass
        # While the kill switch is blocking (after a crash), DNS doesn't
        # work, so reuse the address we found last time.
        cache = os.path.join(STATE_DIR, "last_server.json")
        if killswitch_active():
            if host == self.last_host and self.last_ips:
                return self.last_ips
            try:
                with open(cache) as f:
                    saved = json.load(f)
                if saved.get("host") == host and saved.get("ips"):
                    return saved["ips"]
            except (OSError, ValueError):
                pass
        try:
            infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror:
            raise RuntimeError(f"Couldn't find the address of {host}. Check your internet.")
        ips = sorted({info[4][0] for info in infos})
        os.makedirs(STATE_DIR, exist_ok=True)
        with open(cache, "w") as f:
            json.dump({"host": host, "ips": ips}, f)
        return ips

    def write_config(self, server_ip, port, user, password, api_port, api_secret):
        os.makedirs(RUN_DIR, mode=0o700, exist_ok=True)
        if not IS_WIN:
            os.chmod(RUN_DIR, 0o700)
        proxy = {"name": "Proxy", "type": "socks5", "server": server_ip,
                 "port": int(port), "udp": False}
        if user:
            proxy["username"] = user
            proxy["password"] = password
        config = {
            "allow-lan": False,
            "mode": "rule",
            "log-level": "info",
            "ipv6": True,
            "find-process-mode": "off",
            "geo-auto-update": False,
            # Local-only API so the window can show the speed. The secret stops
            # other programs on this PC from using it.
            "external-controller": f"127.0.0.1:{api_port}",
            "secret": api_secret,
            "tun": {
                "enable": True,
                "device": TUN_DEV,
                # gVisor handles TCP inside the engine. "mixed"/"system" hand
                # it back to the kernel as *incoming* packets, which firewalls
                # like UFW (default: drop incoming) silently throw away.
                "stack": "gvisor",
                "auto-route": True,
                "auto-detect-interface": True,
                "strict-route": True,  # on Windows this also stops DNS leaks
                # Own routing slots, so we never clash with Clash Verge (2022/9000).
                "iproute2-table-index": ROUTE_TABLE,
                "iproute2-rule-index": RULE_INDEX,
                "dns-hijack": ["any:53", "tcp://any:53"],
                # Tailscale's addresses go straight to the Tailscale adapter.
                "route-exclude-address": TAILSCALE_V4 + TAILSCALE_V6,
            },
            "dns": {
                "enable": True,
                "listen": f"127.0.0.1:{DNS_PORT}",
                "ipv6": False,
                "enhanced-mode": "fake-ip",
                "fake-ip-range": "198.18.0.1/16",
                "fake-ip-filter": ["+.lan", "+.local", "+.ts.net"],
                # Tailnet names (*.ts.net) are answered by Tailscale's MagicDNS.
                "nameserver-policy": {"+.ts.net": "100.100.100.100"},
                # Lookups travel through the proxy too: no DNS leak.
                "nameserver": ["https://1.1.1.1/dns-query#Proxy"],
            },
            "proxies": [proxy],
            # The proxy has no UDP. Without this rule mihomo would send UDP
            # (QUIC, calls) DIRECT with your real IP. Rejecting it makes
            # browsers fall back to TCP, which goes through the proxy.
            "rules": ["NETWORK,UDP,REJECT", "MATCH,Proxy"],
        }
        path = os.path.join(RUN_DIR, "config.yaml")
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            json.dump(config, f, indent=2)  # JSON is valid YAML
        return path

    def start(self, host, port, user, password, killswitch):
        with self.lock:
            self._stop_proc()
            mihomo = find_mihomo()
            if not mihomo:
                raise RuntimeError("The mihomo engine wasn't found. Install Clash Verge Rev, "
                                   "or put mihomo in the app's bin folder.")
            ips = self.resolve(host)
            self.last_host, self.last_ips, self.port = host, ips, port
            if killswitch:
                killswitch_on(ips, port)  # before the tunnel: no leak at start
            else:
                killswitch_off()
            self._remember_lockdown(killswitch, host, ips, port)
            api_port, api_secret = free_local_port(), secrets.token_urlsafe(24)
            cfg = self.write_config(ips[0], port, user, password, api_port, api_secret)
            self.expected_exit = False
            self.up.clear()
            self.proc = subprocess.Popen(
                [mihomo, "-d", RUN_DIR, "-f", cfg],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                encoding="utf-8", errors="replace", creationflags=NO_WINDOW,
            )
            proc = self.proc
        threading.Thread(target=self._pump_logs, args=(proc,), daemon=True).start()
        for i in range(60):  # up to 12 s
            if proc.poll() is not None:
                return  # _pump_logs reports the crash
            if self.up.is_set() or tun_exists(check_slow=(i % 5 == 4)):
                time.sleep(0.5)  # let routes settle
                if not IS_WIN:
                    linux_dns_redirect(True)
                try:
                    os.remove(cfg)  # the engine has read it; don't leave the password on disk
                except OSError:
                    pass
                emit("started", server=ips[0], api_port=api_port, api_secret=api_secret)
                return
            time.sleep(0.2)
        emit("error", msg="The tunnel didn't start in time.")
        self.stop()

    def _pump_logs(self, proc):
        tail = []
        for line in proc.stdout:
            line = line.rstrip()
            tail = (tail + [line])[-15:]
            if "Tun adapter listening" in line or "TUN] Tun adapter" in line:
                self.up.set()
            emit("log", line=line)
        code = proc.wait()
        if proc is self.proc and not self.expected_exit:
            if not IS_WIN:
                linux_dns_redirect(False)
                linux_cleanup_network()  # the kill switch (if on) keeps you blocked
            emit("crashed", code=code, tail=tail[-5:], killswitch=self.killswitch)

    def _stop_proc(self):
        if self.proc and self.proc.poll() is None:
            self.expected_exit = True
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait()
        self.proc = None
        if not IS_WIN:
            linux_dns_redirect(False)
            linux_cleanup_network()

    def stop(self):
        """Stop the tunnel. With lockdown on, the internet stays blocked."""
        with self.lock:
            self._stop_proc()
            if not self.killswitch:
                killswitch_off()
            cfg = os.path.join(RUN_DIR, "config.yaml")
            if os.path.exists(cfg):
                os.remove(cfg)
        emit("stopped", blocked=self.killswitch)

    def _remember_lockdown(self, on, host, ips, port):
        was_on = bool(load_state().get("on"))
        self.killswitch = on
        save_state(on=on, host=host, ips=list(ips), port=int(port))
        if not IS_WIN and on != was_on:
            try:
                linux_boot_service(on)
            except OSError as exc:
                emit("log", line=f"Boot lockdown: {exc}")

    def set_lockdown(self, on, host, port):
        with self.lock:
            running = self.proc is not None and self.proc.poll() is None
            if on:
                if running and self.last_ips:  # keep allowing the server we use now
                    host, ips, port = self.last_host, self.last_ips, self.port
                else:
                    ips = self.resolve(host)
                killswitch_on(ips, port)
                self.last_host, self.last_ips, self.port = host, ips, port
            else:
                killswitch_off()
                ips = self.last_ips
            self._remember_lockdown(on, host or self.last_host, ips or [], port or self.port or 0)
        emit("lockdown", on=on, blocked=on and not running)


def _safe(fn, *args):
    try:
        fn(*args)
    except Exception as exc:
        emit("error", msg=str(exc))


def boot():
    """Run by the boot service: block before the network comes up."""
    state = load_state()
    if state.get("on") and state.get("ips") and not IS_WIN:
        killswitch_on(state["ips"], state.get("port") or 0)


def main():
    if "--boot" in sys.argv:
        return boot()
    if not is_admin():
        print("This helper needs admin rights (the app starts it for you).", file=sys.stderr)
        sys.exit(1)
    if IS_WIN:
        sys.stdin.reconfigure(encoding="utf-8")
        sys.stdout.reconfigure(encoding="utf-8")
    tunnel = Tunnel()
    state = load_state()
    tunnel.last_host, tunnel.last_ips, tunnel.port = (
        state.get("host"), state.get("ips") or [], state.get("port"))
    tunnel.killswitch = bool(state.get("on"))
    if tunnel.killswitch and tunnel.last_ips:
        try:  # lockdown is on: make sure the block is in place right now
            killswitch_on(tunnel.last_ips, tunnel.port or 0)
        except Exception as exc:
            emit("error", msg=str(exc))
    elif killswitch_active():
        tunnel.killswitch = True  # a block left over from an older version

    def shutdown(*_):
        tunnel.stop()
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, shutdown)
    emit("ready", mihomo=find_mihomo(), blocked=killswitch_active(), lockdown=tunnel.killswitch)

    for raw in sys.stdin:
        try:
            msg = json.loads(raw)
        except json.JSONDecodeError:
            continue
        cmd = msg.get("cmd")
        try:
            if cmd == "start":
                args = (msg["host"], msg["port"], msg.get("user", ""),
                        msg.get("pass", ""), bool(msg.get("killswitch")))
                threading.Thread(target=_safe, args=(tunnel.start, *args), daemon=True).start()
            elif cmd == "stop":
                tunnel.stop()
            elif cmd in ("lockdown", "killswitch"):
                tunnel.set_lockdown(bool(msg.get("on")), msg.get("host"), msg.get("port"))
            elif cmd == "quit":
                break
        except Exception as exc:  # report, keep running
            emit("error", msg=str(exc))

    # Quit, or the app vanished: the tunnel stops. With lockdown on the
    # internet stays blocked until you reconnect or turn lockdown off.
    tunnel.stop()


if __name__ == "__main__":
    main()
