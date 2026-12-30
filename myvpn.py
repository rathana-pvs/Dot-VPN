#!/usr/bin/env python3
"""Dot VPN: a one-button app that sends all of your PC's traffic through a
SOCKS5 proxy, with always-on lockdown. Works on Linux and Windows.

Run:      python myvpn.py
Windows:  asks for admin rights (UAC) when it starts.
Linux:    asks for your password (pkexec) when it starts with lockdown on,
          or the first time you press Connect.
"""
import html
import json
import math
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from string import Template

IS_WIN = os.name == "nt"
FROZEN = getattr(sys, "frozen", False)  # built into an .exe with PyInstaller
APP_DIR = os.path.dirname(sys.executable if FROZEN else os.path.abspath(__file__))
HELPER = os.path.join(APP_DIR, "myvpn_helper.py")
APP_NAME = "Dot VPN"
KEYRING_SERVICE = "MyVPN"

if IS_WIN:
    CONFIG_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "MyVPN")
    BLOCK_MARKER = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "MyVPN", "blocked")
else:
    CONFIG_DIR = os.path.join(os.environ.get("XDG_CONFIG_HOME", os.path.expanduser("~/.config")), "myvpn")
    BLOCK_MARKER = "/run/myvpn-blocked"
BOOT_UNIT = "/etc/systemd/system/myvpn-lockdown.service"
SETTINGS_FILE = os.path.join(CONFIG_DIR, "settings.json")
LOG_FILE = os.path.join(CONFIG_DIR, "engine.log")


# ------------------------------------------------------------ before Qt loads

def windows_relaunch_as_admin():
    """The tunnel needs admin rights on Windows: ask once with UAC."""
    import ctypes
    if ctypes.windll.shell32.IsUserAnAdmin():
        return
    if FROZEN:
        exe, params = sys.executable, " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        exe = sys.executable.replace("python.exe", "pythonw.exe")
        params = " ".join(f'"{a}"' for a in [os.path.abspath(__file__)] + sys.argv[1:])
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    if rc <= 32:
        ctypes.windll.user32.MessageBoxW(None, "Dot VPN needs admin rights to protect all of "
                                         "your traffic.", APP_NAME, 0x10)
    sys.exit(0)


if "--helper" in sys.argv:  # the .exe build runs its own helper this way
    sys.argv.remove("--helper")
    sys.path.insert(0, APP_DIR)
    import myvpn_helper
    myvpn_helper.main()
    sys.exit(0)

if IS_WIN and "--export-icons" not in sys.argv:
    windows_relaunch_as_admin()

import keyring  # noqa: E402
from PySide6.QtCore import QObject, QProcess, QPointF, QRectF, Qt, QTimer, Signal  # noqa: E402
from PySide6.QtGui import QAction, QColor, QFont, QIcon, QPainter, QPalette, QPen, QPixmap  # noqa: E402
from PySide6.QtNetwork import QLocalServer, QLocalSocket  # noqa: E402
from PySide6.QtWidgets import (  # noqa: E402
    QApplication, QCheckBox, QDialog, QFrame, QGridLayout, QHBoxLayout, QLabel, QLayout,
    QLineEdit, QMenu, QMessageBox, QPushButton, QSizePolicy, QSystemTrayIcon, QToolButton,
    QVBoxLayout, QWidget,
)

# ------------------------------------------------------------------ settings

DEFAULTS = {"host": "", "port": 10001, "user": "", "killswitch": False,
            "autoreconnect": True, "start_hidden": False}


def load_settings():
    s = dict(DEFAULTS)
    try:
        with open(SETTINGS_FILE) as f:
            s.update(json.load(f))
    except (OSError, ValueError):
        pass
    return s


def save_settings(s):
    os.makedirs(CONFIG_DIR, exist_ok=True)
    with open(SETTINGS_FILE, "w") as f:
        json.dump(s, f, indent=2)


def key_name(s):
    return f"{s['user']}@{s['host']}:{s['port']}"


def get_password(s):
    try:
        return keyring.get_password(KEYRING_SERVICE, key_name(s)) or ""
    except Exception:
        return ""


def set_password(s, password):
    keyring.set_password(KEYRING_SERVICE, key_name(s), password)


BLOCKED_MSG = "Lockdown is on: no internet until you connect."


# ------------------------------------------------------------------- network

def flag_emoji(code):
    """'KH' -> the Cambodian flag emoji (built from two regional-indicator letters)."""
    code = (code or "").strip().upper()
    if len(code) != 2 or not code.isalpha() or not code.isascii():
        return ""
    return "".join(chr(0x1F1E6 + ord(ch) - ord("A")) for ch in code)


def _fmt_info(d):
    country = d.get("country") or ""
    # ip-api gives countryCode + country name; ipinfo gives only the code in "country".
    code = d.get("countryCode") or (country if len(country) == 2 else "")
    if len(country) == 2 and not d.get("countryCode"):
        country = ""
    city = d.get("city") or ""
    place = ", ".join(x for x in (city if city != country else "", country or code) if x)
    flag = flag_emoji(code)
    return {"ip": d.get("query") or d.get("ip") or "?", "place": place, "flag": flag}


def get_ip_info(timeout=8):
    """Ask a public service which IP the internet sees."""
    try:
        with urllib.request.urlopen("http://ip-api.com/json/?fields=status,country,countryCode,city,query",
                                    timeout=timeout) as r:
            d = json.load(r)
        if d.get("status") == "success":
            return _fmt_info(d)
    except Exception:
        pass
    with urllib.request.urlopen("https://ipinfo.io/json", timeout=timeout) as r:
        return _fmt_info(json.load(r))


def check_online(timeout=8):
    try:
        with urllib.request.urlopen("http://cp.cloudflare.com/generate_204", timeout=timeout) as r:
            return r.status in (200, 204)
    except Exception:
        return False


def _recv(sock, n):
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("The proxy closed the connection.")
        data += chunk
    return data


def socks5_test(host, port, user, password, timeout=12):
    """Log in to the SOCKS5 proxy directly and ask which IP it gives you.
    Doesn't touch your system's routing, so it's safe to run any time."""
    target = b"ip-api.com"
    try:
        sock = socket.create_connection((host, int(port)), timeout=timeout)
    except socket.gaierror:
        raise ConnectionError(f"Couldn't find {host}. Check the host name.")
    except OSError as e:
        raise ConnectionError(f"Couldn't reach {host}:{port} ({e.strerror or e}).")
    with sock:
        sock.settimeout(timeout)
        methods = b"\x00\x02" if user else b"\x00"
        sock.sendall(b"\x05" + bytes([len(methods)]) + methods)
        ver, method = _recv(sock, 2)
        if ver != 5:
            raise ConnectionError("That port isn't a SOCKS5 proxy.")
        if method == 0x02:
            u, p = user.encode(), password.encode()
            sock.sendall(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            if _recv(sock, 2)[1] != 0:
                raise ConnectionError("Wrong username or password.")
        elif method == 0xFF:
            raise ConnectionError("The proxy wants a username and password.")
        sock.sendall(b"\x05\x01\x00\x03" + bytes([len(target)]) + target + (80).to_bytes(2, "big"))
        head = _recv(sock, 4)
        if head[1] != 0:
            raise ConnectionError(f"The proxy refused the connection (code {head[1]}).")
        atyp = head[3]
        _recv(sock, {1: 4, 4: 16}.get(atyp) or _recv(sock, 1)[0])
        _recv(sock, 2)
        sock.sendall(b"GET /json/?fields=status,country,countryCode,city,query HTTP/1.0\r\n"
                     b"Host: ip-api.com\r\nConnection: close\r\n\r\n")
        resp = b""
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            resp += chunk
    body = resp.split(b"\r\n\r\n", 1)[-1]
    return _fmt_info(json.loads(body))


# Ignore any http_proxy settings: the engine's API is on this PC.
_LOCAL = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def get_traffic_totals(port, secret, timeout=2):
    """Bytes sent and received through the tunnel since the engine started."""
    req = urllib.request.Request(f"http://127.0.0.1:{port}/connections",
                                 headers={"Authorization": f"Bearer {secret}"})
    with _LOCAL.open(req, timeout=timeout) as r:
        d = json.loads(r.read())
    return d.get("uploadTotal", 0), d.get("downloadTotal", 0), time.monotonic()


def fmt_speed(bytes_per_s):
    """Bytes per second -> megabits per second, like speed-test sites show."""
    mbps = bytes_per_s * 8 / 1_000_000
    return f"{mbps:.2f} Mbps" if mbps < 10 else f"{mbps:.1f} Mbps"


class Bridge(QObject):
    """Carries results from background threads back to the window."""
    done = Signal(str, object)


def run_bg(bridge, tag, fn, *args):
    def work():
        try:
            bridge.done.emit(tag, ("ok", fn(*args)))
        except Exception as e:
            bridge.done.emit(tag, ("err", str(e)))
    threading.Thread(target=work, daemon=True).start()


# --------------------------------------------------------------------- icons

STATE_COLORS = {"off": "#8a8a85", "busy": "#d99a1e", "on": "#2e9d57", "blocked": "#d0453f"}


def make_icon(state, size=64):
    pm = QPixmap(size, size)
    pm.fill(Qt.transparent)
    p = QPainter(pm)
    p.setRenderHint(QPainter.Antialiasing)
    s = size / 64
    c = QPointF(32 * s, 32 * s)
    # Dot VPN: a coloured disc (colour = state) with a white dot in the middle.
    p.setPen(Qt.NoPen)
    p.setBrush(QColor(STATE_COLORS[state]))
    p.drawEllipse(c, 29 * s, 29 * s)
    p.setBrush(QColor("white"))
    p.drawEllipse(c, 11 * s, 11 * s)
    p.end()
    return QIcon(pm)


# -------------------------------------------------------------------- styles

# Two colour sets; the app follows the system's light/dark setting and
# switches live when it changes. DOTVPN_THEME=light|dark forces one.
LIGHT = {
    "text": "#1f1f1d", "bg": "#ffffff", "muted": "#6b6a65", "hint": "#8a8a85",
    "line": "#e6e5e0", "input_bg": "#ffffff", "input_border": "#d6d5cf",
    "btn_bg": "#ffffff", "btn_border": "#c9c8c2", "btn_hover": "#f6f5f1",
    "primary_bg": "#1f1f1d", "primary_fg": "#ffffff", "primary_hover": "#3d3d3a",
    "link": "#2f63b8", "tool_hover": "#f0efea", "ok": "#1e6b3a", "err": "#a32d2d",
    "pill_bg": "#efeee9", "pill_fg": "#5f5e5a",
    "on_bg": "#e3f4e8", "on_fg": "#1e6b3a", "busy_bg": "#fbf0d9", "busy_fg": "#7a5200",
    "blk_bg": "#fbe4e2", "blk_fg": "#8a1f1f",
    "power_bg": "#ffffff", "power_hover": "#f6f5f1", "power_border": "#c9c8c2",
    "power_fg": "#3d3d3a", "switch_off": "#b9b8b2", "focus": "#4a7fd4",
}
DARK = {
    "text": "#e8e6e1", "bg": "#1e1f22", "muted": "#a3a19b", "hint": "#8f8d87",
    "line": "#34353a", "input_bg": "#2a2b2f", "input_border": "#45464c",
    "btn_bg": "#2a2b2f", "btn_border": "#4a4b51", "btn_hover": "#34353a",
    "primary_bg": "#e8e6e1", "primary_fg": "#1e1f22", "primary_hover": "#cfcdc7",
    "link": "#7fa8ef", "tool_hover": "#303136", "ok": "#6fcf8f", "err": "#f08a84",
    "pill_bg": "#2e2f33", "pill_fg": "#b5b3ad",
    "on_bg": "#1d3a27", "on_fg": "#7fd99d", "busy_bg": "#3d2f12", "busy_fg": "#f0c060",
    "blk_bg": "#43201e", "blk_fg": "#f39a94",
    "power_bg": "#26272b", "power_hover": "#2e2f34", "power_border": "#4a4b51",
    "power_fg": "#e0ded8", "switch_off": "#55565c", "focus": "#6f9be6",
}
THEME = dict(LIGHT)

QSS = """
QWidget { font-size: 13px; color: $text; }
#Main, QDialog { background: $bg; }
#Title { font-size: 16px; font-weight: 700; }
#Pill { padding: 4px 14px; border-radius: 10px; background: $pill_bg; color: $pill_fg; }
#Pill[state="on"] { background: $on_bg; color: $on_fg; }
#Pill[state="busy"] { background: $busy_bg; color: $busy_fg; }
#Pill[state="blocked"] { background: $blk_bg; color: $blk_fg; }
#Power { border-radius: 75px; border: 2px solid $power_border; background: $power_bg;
         font-size: 15px; font-weight: 600; color: $power_fg; padding: 0; }
#Power:hover { background: $power_hover; }
#Power[state="on"] { background: $on_bg; border-color: #2e9d57; color: $on_fg; }
#Power[state="busy"] { border-color: #d99a1e; color: $busy_fg; }
#Power[state="blocked"] { border-color: #d0453f; color: $blk_fg; }
#PowerIcon { font-size: 38px; }
#PowerText { font-size: 15px; font-weight: 600; }
#Sub { color: $muted; }
#Key { color: $muted; }
#Line { color: $line; background: $line; max-height: 1px; border: none; }
QLineEdit { padding: 6px 8px; min-height: 22px; border: 1px solid $input_border; border-radius: 6px;
            background: $input_bg; color: $text; }
QLineEdit:focus { border-color: $focus; }
QPushButton { padding: 7px 14px; border: 1px solid $btn_border; border-radius: 6px; background: $btn_bg; }
QPushButton:hover { background: $btn_hover; }
QPushButton#Primary { background: $primary_bg; color: $primary_fg; border-color: $primary_bg; }
QPushButton#Primary:hover { background: $primary_hover; }
QPushButton#Link { border: none; color: $link; padding: 2px; background: transparent; }
QToolButton { border: none; font-size: 18px; padding: 2px 6px; border-radius: 6px; }
QToolButton:hover { background: $tool_hover; }
#Hint { color: $hint; font-size: 12px; }
#Ok { color: $ok; } #Err { color: $err; }
"""

_SYSTEM_DARK = None  # the system palette's lightness, read once before we replace it


def system_is_dark(app):
    forced = os.environ.get("DOTVPN_THEME", "").lower()
    if forced in ("light", "dark"):
        return forced == "dark"
    try:
        scheme = app.styleHints().colorScheme()
        if scheme == Qt.ColorScheme.Dark:
            return True
        if scheme == Qt.ColorScheme.Light:
            return False
    except AttributeError:  # Qt older than 6.5
        pass
    return bool(_SYSTEM_DARK)


def apply_theme(app):
    """Load the light or dark colours into the stylesheet and the palette
    (the palette covers menus, message boxes and checkboxes)."""
    global _SYSTEM_DARK
    if _SYSTEM_DARK is None:
        _SYSTEM_DARK = app.palette().color(QPalette.Window).lightness() < 128
    THEME.clear()
    THEME.update(DARK if system_is_dark(app) else LIGHT)
    pal = QPalette()
    for role, key in ((QPalette.Window, "bg"), (QPalette.WindowText, "text"),
                      (QPalette.Base, "input_bg"), (QPalette.AlternateBase, "btn_hover"),
                      (QPalette.Text, "text"), (QPalette.Button, "btn_bg"),
                      (QPalette.ButtonText, "text"), (QPalette.ToolTipBase, "bg"),
                      (QPalette.ToolTipText, "text"), (QPalette.PlaceholderText, "hint"),
                      (QPalette.Mid, "line"), (QPalette.Link, "link")):
        pal.setColor(role, QColor(THEME[key]))
    pal.setColor(QPalette.Highlight, QColor(THEME["focus"]))
    pal.setColor(QPalette.HighlightedText, QColor("#ffffff"))
    pal.setColor(QPalette.Disabled, QPalette.Text, QColor(THEME["hint"]))
    pal.setColor(QPalette.Disabled, QPalette.WindowText, QColor(THEME["hint"]))
    pal.setColor(QPalette.Disabled, QPalette.ButtonText, QColor(THEME["hint"]))
    app.setPalette(pal)
    app.setStyleSheet(Template(QSS).substitute(THEME))


# ------------------------------------------------------------- toggle switch

class ToggleSwitch(QCheckBox):
    """A clear on/off switch: green with the knob on the right when on,
    grey with the knob on the left when off. Easy to see on any theme."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setFixedSize(46, 26)
        self.setCursor(Qt.PointingHandCursor)
        self.toggled.connect(lambda _: self.update())

    def hitButton(self, pos):
        return self.rect().contains(pos)

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        on = self.isChecked()
        r = QRectF(1, 1, self.width() - 2, self.height() - 2)
        p.setPen(Qt.NoPen)
        p.setBrush(QColor("#2e9d57" if on else THEME["switch_off"]))
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        d = r.height() - 6
        x = r.right() - d - 3 if on else r.left() + 3
        p.setBrush(QColor("#ffffff"))
        p.drawEllipse(QRectF(x, r.top() + 3, d, d))
        p.end()


# ------------------------------------------------------- power button halo

class PowerHalo(QWidget):
    """Holds the round power button and draws animated rings around it:
    off = a slow breathing ring, connecting = spinning arcs,
    connected = ripples flowing outward, blocked = a red pulse."""

    SIZE = 216

    def __init__(self, button, parent=None):
        super().__init__(parent)
        self.setFixedSize(self.SIZE, self.SIZE)
        self.look = "off"
        button.setParent(self)
        offset = (self.SIZE - button.width()) // 2
        button.move(offset, offset)
        self.btn_r = button.width() / 2
        self.t0 = time.monotonic()
        self.timer = QTimer(self)
        self.timer.setInterval(33)  # ~30 fps, only while the window is showing
        self.timer.timeout.connect(self.update)

    def set_look(self, look):
        self.look = look
        self.t0 = time.monotonic()  # each new state starts its animation fresh
        self.update()

    def showEvent(self, event):
        self.timer.start()
        super().showEvent(event)

    def hideEvent(self, event):
        self.timer.stop()
        super().hideEvent(event)

    def paintEvent(self, _event):
        t = time.monotonic() - self.t0
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        c = QPointF(self.width() / 2, self.height() / 2)
        R = self.btn_r
        room = self.width() / 2 - R - 3
        base = QColor(THEME["power_border"] if self.look == "off" else STATE_COLORS[self.look])

        def colour(alpha):
            col = QColor(base)
            col.setAlphaF(max(0.0, min(1.0, alpha)))
            return col

        def ring(r, alpha, width):
            pen = QPen(colour(alpha))
            pen.setWidthF(width)
            p.setPen(pen)
            p.setBrush(Qt.NoBrush)
            p.drawEllipse(c, r, r)

        def glow(r, alpha):
            p.setPen(Qt.NoPen)
            p.setBrush(colour(alpha))
            p.drawEllipse(c, r, r)

        if self.look == "on":
            wave = 0.5 + 0.5 * math.sin(t * 2 * math.pi / 2.4)
            glow(R + 5 + 3 * wave, 0.10 + 0.08 * wave)
            for i in range(3):
                f = (t / 2.4 + i / 3) % 1.0
                ring(R + 2 + room * (1 - (1 - f) ** 2), (1 - f) * 0.6, 2.5)
        elif self.look == "busy":
            ring(R + 12, 0.18, 3)
            for r, width, speed, span, alpha in ((R + 12, 4, 300, 70, 0.95),
                                                 (R + 23, 2, -180, 50, 0.5)):
                pen = QPen(colour(alpha))
                pen.setWidthF(width)
                pen.setCapStyle(Qt.RoundCap)
                p.setPen(pen)
                rect = QRectF(c.x() - r, c.y() - r, 2 * r, 2 * r)
                for k in (0, 180):
                    p.drawArc(rect, int(((t * speed + k) % 360) * 16), int(span * 16))
        elif self.look == "blocked":
            ring(R + 6, 0.35, 2)
            f = (t / 1.6) % 1.0
            ring(R + 2 + room * f, (1 - f) * 0.7, 3)
        else:
            wave = 0.5 + 0.5 * math.sin(t * 2 * math.pi / 3.5)
            ring(R + 8 + 6 * wave, 0.25 + 0.35 * wave, 2)
        p.end()


# ------------------------------------------------------------ settings window

class SettingsDialog(QDialog):
    def __init__(self, parent, settings):
        super().__init__(parent)
        self.setWindowTitle("Settings")
        self.setMinimumWidth(380)
        # A small form: no maximise button (the window also can't be resized).
        self.setWindowFlag(Qt.WindowMaximizeButtonHint, False)
        self.s = dict(settings)
        self.bridge = Bridge()
        self.bridge.done.connect(self._on_test)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 16, 20, 16)
        lay.setSizeConstraint(QLayout.SetFixedSize)  # always exactly fits the fields

        # Brand header: logo, app name, and what this window is.
        head = QHBoxLayout()
        logo = QLabel()
        logo.setPixmap(make_icon("on", 96).pixmap(32, 32))
        head.addWidget(logo)
        head.addSpacing(8)
        names = QVBoxLayout()
        names.setSpacing(0)
        name = QLabel(APP_NAME)
        name.setObjectName("Title")
        sub = QLabel("Settings")
        sub.setObjectName("Key")
        names.addWidget(name)
        names.addWidget(sub)
        head.addLayout(names)
        head.addStretch()
        lay.addLayout(head)
        lay.addSpacing(8)
        line = QFrame()
        line.setObjectName("Line")
        lay.addWidget(line)
        lay.addSpacing(6)

        def field(label, widget):
            lab = QLabel(label)
            lab.setObjectName("Key")
            lay.addWidget(lab)
            lay.addWidget(widget)

        self.host = QLineEdit(self.s["host"])
        self.host.setPlaceholderText("isp.decodo.com")
        field("Proxy host", self.host)
        row = QHBoxLayout()
        left, right = QVBoxLayout(), QVBoxLayout()
        self.port = QLineEdit(str(self.s["port"]))
        self.user = QLineEdit(self.s["user"])
        self.user.setPlaceholderText("your-username")
        for box, label, w in ((left, "Port", self.port), (right, "Username", self.user)):
            lab = QLabel(label)
            lab.setObjectName("Key")
            box.addWidget(lab)
            box.addWidget(w)
        row.addLayout(left, 1)
        row.addLayout(right, 2)
        lay.addLayout(row)
        self.pw = QLineEdit(get_password(self.s) if self.s["host"] else "")
        self.pw.setEchoMode(QLineEdit.Password)
        field("Password", self.pw)
        hint = QLabel("🔒 Saved in " + ("Windows Credential Manager" if IS_WIN else "your system keyring"))
        hint.setObjectName("Hint")
        lay.addWidget(hint)

        line = QFrame()
        line.setObjectName("Line")
        lay.addSpacing(6)
        lay.addWidget(line)
        self.ks, self.ar, self.sh = ToggleSwitch(), ToggleSwitch(), ToggleSwitch()
        for sw, key, text, hint_text in (
                (self.ks, "killswitch", "Always-on lockdown", "No internet at all unless the VPN is connected"),
                (self.ar, "autoreconnect", "Auto-reconnect", "Reconnect by itself after a drop"),
                (self.sh, "start_hidden", "Start hidden", "Open in the tray, not as a window")):
            sw.setChecked(self.s[key])
            r = QHBoxLayout()
            texts = QVBoxLayout()
            texts.setSpacing(0)
            t = QLabel(text)
            h = QLabel(hint_text)
            h.setObjectName("Hint")
            texts.addWidget(t)
            texts.addWidget(h)
            r.addLayout(texts)
            r.addStretch()
            r.addWidget(sw, 0, Qt.AlignVCenter)
            lay.addSpacing(4)
            lay.addLayout(r)

        self.result = QLabel("")
        self.result.setWordWrap(True)
        lay.addWidget(self.result)
        btns = QHBoxLayout()
        self.test_btn = QPushButton("Test proxy")
        self.test_btn.clicked.connect(self.test)
        save = QPushButton("Save")
        save.setObjectName("Primary")
        save.clicked.connect(self.save)
        btns.addWidget(self.test_btn)
        btns.addWidget(save)
        lay.addLayout(btns)

    def _values(self):
        host = self.host.text().strip()
        try:
            port = int(self.port.text().strip())
            assert 0 < port < 65536
        except (ValueError, AssertionError):
            return None, "Enter a port number between 1 and 65535."
        if not host:
            return None, "Enter the proxy host."
        return (host, port, self.user.text().strip(), self.pw.text()), None

    def _show(self, text, ok):
        self.result.setObjectName("Ok" if ok else "Err")
        self.result.setStyleSheet("")
        self.result.setText(text)

    def test(self):
        vals, err = self._values()
        if err:
            return self._show(err, False)
        self.test_btn.setEnabled(False)
        self._show("Testing…", True)
        run_bg(self.bridge, "test", socks5_test, *vals)

    def _on_test(self, tag, result):
        self.test_btn.setEnabled(True)
        kind, val = result
        if kind == "ok":
            self._show(f"✓ Proxy works. You'd appear as {val['ip']} ({val['flag']} {val['place']}).", True)
        else:
            self._show("✗ " + val, False)

    def save(self):
        vals, err = self._values()
        if err:
            return self._show(err, False)
        host, port, user, pw = vals
        self.s.update(host=host, port=port, user=user, killswitch=self.ks.isChecked(),
                      autoreconnect=self.ar.isChecked(), start_hidden=self.sh.isChecked())
        try:
            set_password(self.s, pw)
        except Exception as e:
            return self._show(f"Couldn't save the password: {e}", False)
        save_settings(self.s)
        self.accept()


# --------------------------------------------------------------- main window

class MainWindow(QWidget):
    def __init__(self):
        super().__init__()
        self.setObjectName("Main")
        self.setWindowTitle(APP_NAME)
        self.setWindowIcon(make_icon("on"))
        self.setFixedWidth(340)
        # Compact window: no maximise button, and its height always fits the content.
        self.setWindowFlag(Qt.WindowMaximizeButtonHint, False)
        self.s = load_settings()
        self.state = "off"
        self.want_connected = False
        self.helper = None
        self.helper_ready = False
        self.pending = None
        self.connected_at = None
        self.fail_count = 0
        self.retries = 0
        self.verify_tries = 0
        self.real_ip = None
        self.told_about_tray = False
        self.after_stop_msg = None
        self.cancelled = False
        self.log_lines = []
        self.api = None          # (port, secret) of the engine's local API
        self.last_totals = None  # (up, down, when) from the previous reading
        self.speed_busy = False
        self.bridge = Bridge()
        self.bridge.done.connect(self._bg_done)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 14, 20, 18)
        lay.addStrut(300)  # 300 + margins = the 340px window width
        lay.setSizeConstraint(QLayout.SetFixedSize)
        top = QHBoxLayout()
        title = QLabel(APP_NAME)
        title.setObjectName("Title")
        gear = QToolButton()
        gear.setText("⚙")
        gear.setToolTip("Settings")
        gear.clicked.connect(self.open_settings)
        logo = QLabel()
        logo.setObjectName("Logo")
        logo.setPixmap(make_icon("on", 96).pixmap(24, 24))
        logo.setToolTip(APP_NAME)
        top.addWidget(logo)
        top.addSpacing(6)
        top.addWidget(title)
        top.addStretch()
        top.addWidget(gear)
        lay.addLayout(top)
        lay.addSpacing(10)

        self.pill = QLabel("Not connected")
        self.pill.setObjectName("Pill")
        lay.addWidget(self.pill, 0, Qt.AlignHCenter)
        self.power = QPushButton()
        self.power.setObjectName("Power")
        self.power.setFixedSize(150, 150)
        self.power.setCursor(Qt.PointingHandCursor)
        self.power.clicked.connect(self.toggle)
        inner = QVBoxLayout(self.power)
        inner.setSpacing(2)
        self.power_icon = QLabel("⏻")
        self.power_icon.setObjectName("PowerIcon")
        self.power_text = QLabel("Connect")
        self.power_text.setObjectName("PowerText")
        inner.addStretch()
        for lab in (self.power_icon, self.power_text):
            lab.setAlignment(Qt.AlignCenter)
            lab.setAttribute(Qt.WA_TransparentForMouseEvents)
            inner.addWidget(lab)
        inner.addStretch()
        self.halo = PowerHalo(self.power)
        lay.addWidget(self.halo, 0, Qt.AlignHCenter)
        self.sub = QLabel("Your real IP is visible")
        self.sub.setObjectName("Sub")
        self.sub.setAlignment(Qt.AlignCenter)
        self.sub.setWordWrap(True)
        # Never wider than the window: long messages wrap instead of being cut off.
        self.sub.setSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred)
        lay.addWidget(self.sub)
        self.unblock = QPushButton("Turn off lockdown")
        self.unblock.setObjectName("Link")
        self.unblock.clicked.connect(self.unblock_internet)
        self.unblock.hide()
        lay.addWidget(self.unblock, 0, Qt.AlignHCenter)
        lay.addSpacing(10)
        line = QFrame()
        line.setObjectName("Line")
        lay.addWidget(line)

        grid = QGridLayout()
        grid.setVerticalSpacing(10)
        self.ip_val = QLabel("Checking…")
        self.ip_val.setAlignment(Qt.AlignRight)
        self.ip_val.setTextFormat(Qt.RichText)
        self.proxy_val = QLabel("")
        self.speed_val = QLabel("")
        self.speed_val.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        # Room for the widest reading, so the row doesn't wobble as numbers change.
        self.speed_val.setMinimumWidth(
            self.speed_val.fontMetrics().horizontalAdvance("↓ 888.8 Mbps   ↑ 888.8 Mbps") + 4)
        self.ks_box = ToggleSwitch()
        self.ks_box.setChecked(self.s["killswitch"])
        self.ks_box.toggled.connect(self.set_killswitch)
        for r, (key, w) in enumerate((("Your IP", self.ip_val), ("Speed", self.speed_val),
                                      ("Proxy", self.proxy_val), ("Lockdown", self.ks_box))):
            k = QLabel(key)
            k.setObjectName("Key")
            grid.addWidget(k, r, 0)
            grid.addWidget(w, r, 1, Qt.AlignRight)
            if w is self.speed_val:
                self.speed_key = k
        self._show_speed_row(False)
        lay.addSpacing(6)
        lay.addLayout(grid)
        self._refresh_proxy_label()

        self.clock = QTimer(self, interval=1000, timeout=self._tick)
        self.health = QTimer(self, interval=30000, timeout=self._health_check)

        self._make_tray()
        if os.path.exists(BLOCK_MARKER):
            self.set_state("blocked", BLOCKED_MSG)
        else:
            self.set_state("off")
            self._lookup_real_ip()
        if self.s["killswitch"] and self.s["host"]:
            # Always-on: block now, before you press Connect.
            self.sub.setText("Turning on lockdown…")
            self._send(self._lockdown_msg(True))

    # ---------------------------------------------------------------- tray
    def _make_tray(self):
        self.tray = QSystemTrayIcon(make_icon("off"), self)
        menu = QMenu()
        self.tray_status = QAction("Not connected", menu, enabled=False)
        self.tray_toggle = QAction("Connect", menu, triggered=self.toggle)
        menu.addAction(self.tray_status)
        menu.addSeparator()
        menu.addAction(self.tray_toggle)
        menu.addAction(QAction("Show window", menu, triggered=self.show_window))
        menu.addAction(QAction("Settings", menu, triggered=self.open_settings))
        menu.addSeparator()
        menu.addAction(QAction("Quit", menu, triggered=self.quit_app))
        self.tray.setContextMenu(menu)
        self.tray.activated.connect(
            lambda reason: self.show_window() if reason == QSystemTrayIcon.Trigger else None)
        self.tray.show()

    def show_window(self):
        self.show()
        self.raise_()
        self.activateWindow()

    def notify(self, title, text, critical=False):
        if self.tray.isVisible():
            icon = QSystemTrayIcon.Critical if critical else QSystemTrayIcon.Information
            self.tray.showMessage(title, text, icon, 5000)

    # --------------------------------------------------------------- state
    def restyle(self):
        """Re-colour the parts that are painted by hand (after a state or theme change)."""
        key = {"off": "power_fg", "busy": "busy_fg", "on": "on_fg", "blocked": "blk_fg"}
        color = THEME[key[getattr(self, "look", "off")]]
        for lab in (self.power_icon, self.power_text):
            lab.setStyleSheet(f"color: {color}; background: transparent;")
        for w in self.findChildren(QWidget):
            w.update()

    def set_state(self, state, message=None):
        self.state = state
        look = {"off": "off", "connecting": "busy", "reconnecting": "busy",
                "disconnecting": "busy", "on": "on", "blocked": "blocked"}[state]
        pill = {"off": "Not connected", "connecting": "Connecting…",
                "reconnecting": "Reconnecting…", "disconnecting": "Disconnecting…",
                "on": "Connected", "blocked": "Internet blocked"}[state]
        button = {"off": "Connect", "connecting": "Cancel", "reconnecting": "Cancel",
                  "disconnecting": "…", "on": "Disconnect", "blocked": "Connect"}[state]
        self.pill.setText(pill)
        for w in (self.pill, self.power):
            w.setProperty("state", look)
            w.style().unpolish(w)
            w.style().polish(w)
        self.power_text.setText(button)
        self.look = look
        self.restyle()
        self.halo.set_look(look)
        self.power.setEnabled(state != "disconnecting")
        self.unblock.setVisible(state == "blocked")
        if message is not None:
            self.sub.setText(message)
        elif state == "off":
            self.sub.setText("Your real IP is visible")
        elif state == "connecting":
            self.sub.setText("Starting the secure tunnel…")
        self.tray.setIcon(make_icon(look))
        self.tray.setToolTip(f"{APP_NAME}: {pill}")
        self.tray_status.setText(pill)
        self.tray_toggle.setText("Disconnect" if state in ("on", "connecting", "reconnecting")
                                 else "Connect")
        if state == "on":
            self.clock.start()
            self.health.start()
            if self.api:
                if not self.last_totals:
                    self.speed_val.setText("↓ 0.00 Mbps   ↑ 0.00 Mbps")
                self._show_speed_row(True)
        else:
            self.clock.stop()
            self.health.stop()
            self.last_totals = None
            self._show_speed_row(False)

    def _refresh_proxy_label(self):
        self.proxy_val.setText(f"{self.s['host']}:{self.s['port']}" if self.s["host"]
                               else "Not set up yet")

    def _tick(self):
        if self.connected_at:
            t = int(time.time() - self.connected_at)
            self.sub.setText(f"Connected {t // 3600:02d}:{t // 60 % 60:02d}:{t % 60:02d}")
        if self.api and not self.speed_busy:
            self.speed_busy = True
            run_bg(self.bridge, "speed", get_traffic_totals, *self.api)

    def _show_speed_row(self, on):
        self.speed_key.setVisible(on)
        self.speed_val.setVisible(on)

    def _on_speed(self, kind, val):
        self.speed_busy = False
        if kind != "ok" or not self.api:
            return
        prev, self.last_totals = self.last_totals, val
        if not prev or val[0] < prev[0] or val[1] < prev[1]:
            return  # first reading, or the engine restarted
        dt = max(val[2] - prev[2], 0.001)
        up, down = (val[0] - prev[0]) / dt, (val[1] - prev[1]) / dt
        if self.state != "on":
            return
        self.speed_val.setText(f"↓ {fmt_speed(down)}   ↑ {fmt_speed(up)}")
        self.tray.setToolTip(f"{APP_NAME}: Connected\n↓ {fmt_speed(down)}  ↑ {fmt_speed(up)}")

    def _lookup_real_ip(self):
        self.ip_val.setText("Checking…")
        run_bg(self.bridge, "realip", get_ip_info)

    # ------------------------------------------------------------- actions
    def toggle(self):
        if self.state in ("off", "blocked"):
            self.connect_vpn()
        else:
            self.disconnect()

    def connect_vpn(self):
        if not self.s["host"]:
            self.open_settings()
            if not self.s["host"]:
                return
        self.want_connected = True
        self.retries = 0
        self.set_state("connecting")
        self._send_start()

    def _send_start(self):
        msg = {"cmd": "start", "host": self.s["host"], "port": int(self.s["port"]),
               "user": self.s["user"], "pass": get_password(self.s),
               "killswitch": self.s["killswitch"]}
        self.log_lines = []
        self._send(msg)

    def disconnect(self):
        self.want_connected = False
        self.connected_at = None
        if self.helper and self.helper.state() != QProcess.NotRunning and not self.helper_ready:
            self.pending = None  # still waiting for the password prompt: just cancel
            self.cancelled = True
            self.helper.kill()
            self.set_state("blocked" if os.path.exists(BLOCK_MARKER) else "off")
        elif self.helper and self.helper.state() != QProcess.NotRunning:
            if self.s["killswitch"]:
                self.after_stop_msg = "Disconnected."
            self.set_state("disconnecting", "Disconnecting…")
            self._send({"cmd": "stop"})
        elif os.path.exists(BLOCK_MARKER):
            self.set_state("blocked", BLOCKED_MSG)
        else:
            self.set_state("off")

    def _lockdown_msg(self, on):
        return {"cmd": "lockdown", "on": on, "host": self.s["host"], "port": int(self.s["port"])}

    def set_killswitch(self, on):
        self.s["killswitch"] = on
        save_settings(self.s)
        helper_up = self.helper and self.helper.state() != QProcess.NotRunning
        if on and not self.s["host"]:
            return  # applied once the proxy is set up
        if on or helper_up or os.path.exists(BLOCK_MARKER) or os.path.exists(BOOT_UNIT):
            self.sub.setText("Turning on lockdown…" if on else "Turning off lockdown…")
            self._send(self._lockdown_msg(on))

    def unblock_internet(self):
        if self.ks_box.isChecked():
            self.ks_box.setChecked(False)  # calls set_killswitch(False)
        else:
            self._send(self._lockdown_msg(False))

    def open_settings(self):
        self.show_window()
        dlg = SettingsDialog(self, self.s)
        if dlg.exec():
            old = self.s
            self.s = load_settings()
            self.ks_box.blockSignals(True)
            self.ks_box.setChecked(self.s["killswitch"])
            self.ks_box.blockSignals(False)
            self._refresh_proxy_label()
            changed = (old["killswitch"] != self.s["killswitch"] or
                       (self.s["killswitch"] and (old["host"], old["port"]) !=
                        (self.s["host"], self.s["port"])))
            if changed and self.state not in ("on", "connecting", "reconnecting"):
                self.set_killswitch(self.s["killswitch"])
            if self.state == "on":
                self.sub.setText("Settings saved. Reconnecting with them…")
                self.set_state("reconnecting")
                self._send_start()

    # -------------------------------------------------------------- helper
    def _helper_command(self):
        if IS_WIN:
            if FROZEN:
                return sys.executable, ["--helper"]
            pyw = sys.executable.replace("python.exe", "pythonw.exe")  # no console window
            return pyw, [HELPER]
        if FROZEN:
            return "pkexec", [sys.executable, "--helper"]
        return "pkexec", ["/usr/bin/python3", HELPER]

    def _send(self, msg):
        if not self.helper or self.helper.state() == QProcess.NotRunning:
            self.pending = msg
            self._start_helper()
        elif not self.helper_ready:
            self.pending = msg
        else:
            self.helper.write((json.dumps(msg) + "\n").encode())

    def _start_helper(self):
        self.helper_ready = False
        self.helper = QProcess(self)
        self.helper.setProcessChannelMode(QProcess.SeparateChannels)
        self.helper.readyReadStandardOutput.connect(self._helper_output)
        self.helper.finished.connect(self._helper_finished)
        self._buf = b""
        prog, args = self._helper_command()
        self.helper.start(prog, args)

    def _helper_output(self):
        self._buf += bytes(self.helper.readAllStandardOutput())
        while b"\n" in self._buf:
            line, self._buf = self._buf.split(b"\n", 1)
            try:
                ev = json.loads(line.decode("utf-8", "replace"))
            except ValueError:
                continue
            self._on_event(ev)

    def _helper_finished(self, code, _status):
        was_ready = self.helper_ready
        self.helper_ready = False
        if self.cancelled:
            self.cancelled = False
            return
        if not was_ready:
            self.pending = None
            self.want_connected = False
            if code in (126, 127):
                text = "Admin password was cancelled. It's needed to protect all your traffic."
            else:
                err = bytes(self.helper.readAllStandardError()).decode(errors="replace").strip()
                text = "Couldn't start the helper. " + (err[-200:] if err else f"(code {code})")
            self.set_state("blocked" if os.path.exists(BLOCK_MARKER) else "off", text)
        elif self.state not in ("off",):
            self.set_state("blocked" if os.path.exists(BLOCK_MARKER) else "off",
                           "The helper stopped unexpectedly.")

    def _on_event(self, ev):
        kind = ev.get("event")
        if kind == "ready":
            self.helper_ready = True
            if not ev.get("mihomo"):
                self.set_state("off", "The mihomo engine isn't installed. Install Clash Verge Rev "
                                      "(it includes mihomo), then try again.")
                self.pending = None
                return
            if ev.get("blocked") and self.state == "off":
                self.set_state("blocked", BLOCKED_MSG)
            if self.pending:
                msg, self.pending = self.pending, None
                self._send(msg)
        elif kind == "log":
            self.log_lines = (self.log_lines + [ev.get("line", "")])[-300:]
        elif kind == "started":
            self.api = ((ev["api_port"], ev["api_secret"]) if ev.get("api_port") else None)
            self.last_totals = None
            if self.api:  # first reading now, so speeds show from the first second
                self.speed_busy = True
                run_bg(self.bridge, "speed", get_traffic_totals, *self.api)
            self.sub.setText("Checking the connection…")
            self.verify_tries = 0
            self._verify()
        elif kind == "stopped":
            self.connected_at = None
            self.api = None
            msg, self.after_stop_msg = self.after_stop_msg, None
            if ev.get("blocked"):
                self.set_state("blocked", f"{msg} {BLOCKED_MSG}" if msg else BLOCKED_MSG)
                self.ip_val.setText("Offline")
            else:
                self.set_state("off", msg)
                self._lookup_real_ip()
        elif kind == "lockdown":
            if ev.get("blocked"):
                self.set_state("blocked", BLOCKED_MSG)
                self.ip_val.setText("Offline")
            elif not ev.get("on") and self.state == "blocked":
                self.set_state("off")
                self._lookup_real_ip()
            elif self.state == "on":
                self._tick()
        elif kind == "crashed":
            self._write_log()
            self._lost("The tunnel stopped.", ev.get("killswitch"))
        elif kind == "error":
            self._write_log()
            blocked = os.path.exists(BLOCK_MARKER)
            if self.state in ("connecting", "reconnecting"):
                self.want_connected = False
            self.set_state("blocked" if blocked else ("on" if self.state == "on" else "off"),
                           ev.get("msg", "Something went wrong."))

    def _lost(self, why, blocked):
        self.connected_at = None
        self.api = None
        if self.want_connected and self.s["autoreconnect"] and self.retries < 5:
            self.retries += 1
            self.set_state("reconnecting", f"{why} Reconnecting (try {self.retries} of 5)…")
            self.notify(APP_NAME, "Connection lost. Reconnecting…", critical=True)
            QTimer.singleShot(3000, lambda: self.want_connected and self._send_start())
            return
        self.want_connected = False
        if blocked:
            self.set_state("blocked", f"{why} Lockdown is blocking the internet, so your "
                                      "real IP stays hidden.")
            self.notify(APP_NAME, "Connection lost. Internet blocked by lockdown.", True)
        else:
            self.set_state("off", f"{why} You're not protected right now.")
            self.notify(APP_NAME, "Connection lost. Your real IP is visible.", True)
            self._lookup_real_ip()

    def _verify(self):
        run_bg(self.bridge, "verify", get_ip_info, 6)

    def _show_ip(self, val):
        """IP on the first line; a big country flag and the place under it."""
        flag = f'<span style="font-size: 20px;">{val["flag"]}</span>&nbsp; ' if val.get("flag") else ""
        self.ip_val.setText(f'{html.escape(val["ip"])}<br>{flag}{html.escape(val["place"])}')

    def _health_check(self):
        run_bg(self.bridge, "health", check_online, 8)

    def _bg_done(self, tag, result):
        kind, val = result
        if tag == "speed":
            self._on_speed(kind, val)
        elif tag == "realip":
            if kind == "ok":
                self.real_ip = val["ip"]
                if self.state != "on":
                    self._show_ip(val)
            elif self.state != "on":
                self.ip_val.setText("Offline" if self.state == "blocked" else "Couldn't check")
        elif tag == "verify" and self.state in ("connecting", "reconnecting"):
            if kind == "ok":
                self.retries = 0
                self.fail_count = 0
                self.connected_at = time.time()
                self._show_ip(val)
                self.set_state("on")
                self._tick()
                self.notify(APP_NAME, f"Connected. You appear as {val['ip']} ({val['flag']} {val['place']}).")
            elif self.verify_tries < 4:
                self.verify_tries += 1
                QTimer.singleShot(2000, self._verify)
            else:
                self._write_log()
                tail = " ".join(self.log_lines[-20:]).lower()
                hint = ("The proxy rejected your username or password." if "auth" in tail
                        else "The proxy isn't answering. Check your settings with Test proxy.")
                self.want_connected = False
                self.after_stop_msg = hint
                self._send({"cmd": "stop"})  # lockdown, if on, keeps blocking
                self.set_state("disconnecting", hint)
        elif tag == "health" and self.state == "on":
            if kind == "ok" and val:
                self.fail_count = 0
            else:
                self.fail_count += 1
                if self.fail_count >= 3:
                    self.fail_count = 0
                    if self.s["autoreconnect"]:
                        self.set_state("reconnecting", "The proxy stopped answering. Reconnecting…")
                        self._send_start()
                    else:
                        self.sub.setText("The proxy isn't answering right now.")

    def _write_log(self):
        try:
            os.makedirs(CONFIG_DIR, exist_ok=True)
            with open(LOG_FILE, "w", encoding="utf-8") as f:
                f.write("\n".join(self.log_lines) + "\n")
        except OSError:
            pass

    # ---------------------------------------------------------- lifecycle
    def closeEvent(self, event):
        if self.tray.isVisible():
            event.ignore()
            self.hide()
            if not self.told_about_tray:
                self.told_about_tray = True
                self.notify(APP_NAME, "Still running in the tray. Right-click the icon to quit.")
        else:
            self.quit_app()

    def quit_app(self):
        if self.helper and self.helper.state() != QProcess.NotRunning:
            if self.helper_ready:
                self.helper.write(b'{"cmd": "quit"}\n')
                self.helper.closeWriteChannel()
                self.helper.waitForFinished(8000)
            else:
                self.helper.kill()
        self.tray.hide()
        QApplication.quit()


def export_icons():
    """Write icon files for the desktop shortcut and the Windows .exe."""
    app = QApplication(sys.argv)  # noqa: F841 (needed for QPixmap)
    out = os.path.join(APP_DIR, "assets")
    os.makedirs(out, exist_ok=True)
    make_icon("on", 256).pixmap(256, 256).save(os.path.join(out, "icon.png"))
    make_icon("on", 256).pixmap(256, 256).save(os.path.join(out, "icon.ico"))
    print("icons written to", out)


def main():
    if "--export-icons" in sys.argv:
        return export_icons()
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setQuitOnLastWindowClosed(False)
    app.setStyle("Fusion")
    apply_theme(app)
    f = QFont()
    f.setPointSize(10)
    app.setFont(f)

    # Only one copy at a time: a second launch just shows the first window.
    sock = QLocalSocket()
    sock.connectToServer("myvpn-single-instance")
    if sock.waitForConnected(300):
        sock.write(b"show")
        sock.waitForBytesWritten(300)
        return
    QLocalServer.removeServer("myvpn-single-instance")
    server = QLocalServer()
    server.listen("myvpn-single-instance")

    win = MainWindow()

    def on_scheme_changed(*_):
        apply_theme(app)
        win.restyle()
    try:
        app.styleHints().colorSchemeChanged.connect(on_scheme_changed)
    except AttributeError:  # Qt older than 6.5
        pass
    server.newConnection.connect(lambda: (server.nextPendingConnection(), win.show_window()))
    if not (win.s["start_hidden"] and QSystemTrayIcon.isSystemTrayAvailable()):
        win.show()
    if not win.s["host"]:
        QTimer.singleShot(300, win.open_settings)
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
