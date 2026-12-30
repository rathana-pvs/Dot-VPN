#!/bin/sh
# Build the Linux installer: dist/dotvpn_<version>_<arch>.deb
#
#   linux/build-deb.sh [version]
#
# Needs: the .venv with requirements.txt installed, dpkg-deb, and the mihomo
# engine at bin/mihomo (it is bundled so users don't need Clash Verge).
# Install the result with:  sudo apt install ./dist/dotvpn_<version>_<arch>.deb
set -eu
cd "$(dirname "$(readlink -f "$0")")/.."
VERSION=${1:-1.0.0}
ARCH=$(dpkg --print-architecture)
PY=.venv/bin/python

[ -x bin/mihomo ] || { echo "Put the mihomo engine at bin/mihomo first." >&2; exit 1; }
"$PY" -m PyInstaller --version >/dev/null 2>&1 || .venv/bin/pip install -q pyinstaller

# 1. Freeze the app window (bundles Python, PySide6 and keyring).
rm -rf build/dotvpn dist/dotvpn
"$PY" -m PyInstaller --noconfirm --clean --log-level WARN --windowed --name dotvpn \
    --distpath dist --workpath build --specpath build \
    --exclude-module myvpn_helper --exclude-module tkinter \
    myvpn.py

# 2. Lay out the package.
PKG=build/deb/dotvpn_${VERSION}_${ARCH}
rm -rf "$PKG"
mkdir -p "$PKG/opt/dotvpn/bin" "$PKG/usr/bin" "$PKG/usr/share/applications" \
         "$PKG/usr/share/icons/hicolor/256x256/apps" "$PKG/DEBIAN"
cp -a dist/dotvpn/. "$PKG/opt/dotvpn/"
install -m 644 myvpn_helper.py "$PKG/opt/dotvpn/"   # run as root by pkexec and at boot
install -m 755 fix-internet.sh "$PKG/opt/dotvpn/"
install -m 755 bin/mihomo "$PKG/opt/dotvpn/bin/mihomo"
install -m 644 linux/dotvpn.desktop "$PKG/usr/share/applications/"
install -m 644 assets/icon.png "$PKG/usr/share/icons/hicolor/256x256/apps/dotvpn.png"
ln -s /opt/dotvpn/dotvpn "$PKG/usr/bin/dotvpn"
ln -s /opt/dotvpn/fix-internet.sh "$PKG/usr/bin/dotvpn-fix-internet"

chmod -R u=rwX,go=rX "$PKG"
SIZE=$(du -sk --exclude=DEBIAN "$PKG" | cut -f1)
sed -e "s/@VERSION@/$VERSION/" -e "s/@ARCH@/$ARCH/" -e "s/@SIZE@/$SIZE/" \
    linux/debian/control > "$PKG/DEBIAN/control"
install -m 755 linux/debian/postinst linux/debian/prerm "$PKG/DEBIAN/"

# 3. Build it (files owned by root, so the root helper can't be swapped by a user).
OUT=dist/dotvpn_${VERSION}_${ARCH}.deb
dpkg-deb --root-owner-group -Zxz --build "$PKG" "$OUT"
echo
echo "Built $OUT"
echo "Install:  sudo apt install ./$OUT"
