#!/bin/bash
# Builds Safety Checker for Linux and packages it with an installer script
# (install.sh also installs ClamAV, 7-Zip and ExifTool with the package manager).
# Requirements: Python 3.10+ with Tkinter (Debian/Ubuntu: sudo apt install python3-venv python3-tk)
# Run from the project folder:   bash packaging/build_linux.sh
set -euo pipefail
cd "$(dirname "$0")/.."

PY=${PYTHON:-python3}
"$PY" -c "import tkinter" || { echo "This Python has no Tkinter: sudo apt install python3-tk"; exit 1; }

"$PY" -m venv .venv-build
./.venv-build/bin/pip install --upgrade pip
./.venv-build/bin/pip install -r requirements.txt pyinstaller pytest
./.venv-build/bin/python -m pytest tests -q
./.venv-build/bin/pyinstaller packaging/safety_checker.spec --noconfirm

VERSION=$(./.venv-build/bin/python -c "import safety_checker; print(safety_checker.__version__)")
cp packaging/install_linux.sh dist/safety-checker/install.sh
chmod +x dist/safety-checker/install.sh
tar -C dist -czf "dist/SafetyChecker-$VERSION-linux-$(uname -m).tar.gz" safety-checker
echo
echo "Ready: dist/SafetyChecker-$VERSION-linux-$(uname -m).tar.gz"
echo "Unpack it and run ./safety-checker/install.sh (asks for the password once to install the tools)"
