#!/bin/bash
# Installs Safety Checker and its protection tools.
#
#   ~/.local/opt/safety-checker      the program (for the current user)
#   ~/.local/bin/safety-checker      the command
#   right-click entries              Files (GNOME), Nemo, Caja, Dolphin, Thunar
#   ClamAV, 7-Zip, ExifTool          installed for the whole computer with the package
#                                    manager (the password is asked once)
#
# Install:                 ./install.sh
# Without the tools:       ./install.sh --no-tools
# Uninstall:               ./install.sh --uninstall
set -euo pipefail
SRC="$(cd "$(dirname "$0")" && pwd)"
DEST="$HOME/.local/opt/safety-checker"
BIN="$HOME/.local/bin/safety-checker"

if [ "${1:-}" = "--uninstall" ]; then
    [ -x "$DEST/safety-checker" ] && "$DEST/safety-checker" --uninstall-menu || true
    rm -rf "$DEST" "$BIN"
    echo "Safety Checker was removed (ClamAV, 7-Zip and ExifTool stay installed)."
    exit 0
fi

# --- administrator: sudo in a terminal, otherwise the pkexec password window ---------
if [ "$(id -u)" -eq 0 ]; then
    AS_ROOT=()
elif command -v sudo >/dev/null && [ -t 0 ]; then
    AS_ROOT=(sudo)
elif command -v pkexec >/dev/null; then
    AS_ROOT=(pkexec)
else
    AS_ROOT=(sudo)
fi
root() { "${AS_ROOT[@]}" "$@"; }

try_install() {   # installs the first available package name among those given
    local manager
    read -r -a manager <<< "$1"; shift
    for pkg in "$@"; do
        if root "${manager[@]}" "$pkg" >/dev/null 2>&1; then
            echo "  ✓ $pkg"
            return 0
        fi
    done
    echo "  ✗ could not install: $*"
    return 1
}

install_tools() {
    echo "Installing the protection tools (ClamAV, 7-Zip, ExifTool)..."
    echo "You may be asked for your password."
    if command -v apt-get >/dev/null; then
        root env DEBIAN_FRONTEND=noninteractive apt-get update -qq || true
        local m="apt-get install -y -qq"
        try_install "$m" "clamav" || true
        try_install "$m" "clamav-freshclam" || true
        try_install "$m" "7zip" "p7zip-full" || true
        try_install "$m" "libimage-exiftool-perl" || true
    elif command -v dnf >/dev/null; then
        local m="dnf install -y -q"
        try_install "$m" "clamav" || true
        try_install "$m" "clamav-update" "clamav-freshclam" || true
        try_install "$m" "7zip" "p7zip" || true
        try_install "$m" "perl-Image-ExifTool" || true
    elif command -v pacman >/dev/null; then
        local m="pacman -S --needed --noconfirm"
        try_install "$m" "clamav" || true
        try_install "$m" "7zip" "p7zip" || true
        try_install "$m" "perl-image-exiftool" || true
    elif command -v zypper >/dev/null; then
        local m="zypper -n install"
        try_install "$m" "clamav" || true
        try_install "$m" "7zip" "p7zip-full" || true
        try_install "$m" "exiftool" "perl-Image-ExifTool" || true
    else
        echo "Package manager not recognised: please install ClamAV, 7-Zip and ExifTool yourself."
        return 0
    fi

    # automatic virus-list updates
    local started=""
    if command -v systemctl >/dev/null && [ -d /run/systemd/system ]; then
        for svc in clamav-freshclam freshclam freshclam.timer; do
            if root systemctl enable --now "$svc" >/dev/null 2>&1; then
                echo "  ✓ automatic virus-list updates ($svc)"
                started=1
                break
            fi
        done
    fi
    if [ -z "$started" ] && command -v freshclam >/dev/null; then
        echo "Downloading the virus list (a few minutes)..."
        root freshclam --quiet >/dev/null 2>&1 || echo "  the virus list will be downloaded later (internet connection needed)"
    fi
}

if [ "${1:-}" != "--no-tools" ]; then
    install_tools
fi

mkdir -p "$DEST" "$(dirname "$BIN")"
if [ "$SRC" != "$DEST" ]; then
    rm -rf "$DEST"
    cp -R "$SRC" "$DEST"
fi
ln -sf "$DEST/safety-checker" "$BIN"
"$DEST/safety-checker" --install-menu
echo
echo "Done. Right-click any file and choose \"Scan with Safety Checker\""
echo "(in GNOME Files it is under \"Scripts\"). You can also run: safety-checker"
