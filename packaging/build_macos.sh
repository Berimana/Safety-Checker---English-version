#!/bin/bash
# Builds the Safety Checker installer for macOS: SafetyChecker-<version>-macOS.pkg
#
# The .pkg asks for the administrator password once, installs the app (with ExifTool
# and 7-Zip built in), then its "postinstall" script installs and configures the
# ClamAV antivirus and adds the right-click entry.
#
# Needs: Python 3.10+ WITH Tkinter (python.org installer, or
#        brew install python@3.12 python-tk@3.12), and an internet connection.
# Run from the project folder:   bash packaging/build_macos.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PY=${PYTHON:-python3}
"$PY" -c "import tkinter" || { echo "This Python has no Tkinter. Install python-tk (see above)."; exit 1; }

"$PY" -m venv .venv-build
./.venv-build/bin/pip install --upgrade pip
./.venv-build/bin/pip install -r requirements.txt pyinstaller pytest
./.venv-build/bin/python -m pytest tests -q
./.venv-build/bin/python packaging/fetch_tools.py macos
./.venv-build/bin/pyinstaller packaging/safety_checker.spec --noconfirm

APP="dist/Safety Checker.app"
# "ad hoc" signature of the whole bundle (required on Apple Silicon Macs)
codesign --force --deep --sign - "$APP"

VERSION=$(./.venv-build/bin/python -c "import safety_checker; print(safety_checker.__version__)")
PKG_VERSION="${VERSION%%-*}"
WORK=$(mktemp -d)
mkdir -p "$WORK/root/Applications" "$WORK/scripts"
cp -R "$APP" "$WORK/root/Applications/"
cp packaging/macos/postinstall "$WORK/scripts/postinstall"
cp third_party/macos/clamav.env "$WORK/scripts/clamav.env"
chmod 755 "$WORK/scripts/postinstall"

# the app must always go to /Applications (no "relocation")
pkgbuild --analyze --root "$WORK/root" "$WORK/component.plist"
plutil -replace 0.BundleIsRelocatable -bool false "$WORK/component.plist"

pkgbuild --root "$WORK/root" --component-plist "$WORK/component.plist" \
         --scripts "$WORK/scripts" --identifier org.safetychecker.app \
         --version "$PKG_VERSION" --install-location / "$WORK/SafetyChecker-component.pkg"
productbuild --package "$WORK/SafetyChecker-component.pkg" \
             --identifier org.safetychecker.installer --version "$PKG_VERSION" \
             "dist/SafetyChecker-$VERSION-macOS.pkg"
rm -rf "$WORK"
echo
echo "Ready: dist/SafetyChecker-$VERSION-macOS.pkg"
echo "Double-click it: the installation asks for the Mac's password once."
