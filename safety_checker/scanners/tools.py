"""Finds outside programs (ClamAV, ExifTool, 7-Zip...) on every system.

Search order:
  1. the tools bundled with Safety Checker (the app's "tools" folder)
  2. the PATH
  3. the usual install folders (apps started from Finder or Explorer get a very
     short PATH)
"""

from __future__ import annotations

import glob
import os
import shutil
import subprocess
import sys


def _platform() -> str:
    if sys.platform.startswith("win"):
        return "win32"
    return "darwin" if sys.platform == "darwin" else "linux"


EXTRA_DIRS = {
    "darwin": ["/usr/local/clamav/bin", "/opt/homebrew/bin", "/usr/local/bin", "/opt/local/bin"],
    "linux": ["/usr/bin", "/usr/local/bin", "/snap/bin"],
    "win32": [r"C:\Program Files\ClamAV", r"C:\Program Files (x86)\ClamAV",
              r"C:\Program Files\7-Zip", r"C:\Program Files\ExifTool",
              os.path.expandvars(r"%LOCALAPPDATA%\Programs\ExifTool")],
}


def bundled_dirs() -> list[str]:
    """Folders where the installer put the bundled tools."""
    dirs = []
    meipass = getattr(sys, "_MEIPASS", None)  # app packaged by PyInstaller
    if meipass:
        dirs.append(os.path.join(meipass, "tools"))
    dirs.append(os.path.join(os.path.dirname(os.path.abspath(sys.executable)), "tools"))
    # from the source folder, after "python packaging/fetch_tools.py"
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    plat = {"win32": "windows", "darwin": "macos"}.get(_platform())
    if plat:
        dirs.append(os.path.join(root, "third_party", plat, "tools"))
    return dirs


def find_tool(name: str) -> str | None:
    for d in bundled_dirs():
        for candidate in (os.path.join(d, name), os.path.join(d, name + ".exe"),
                          os.path.join(d, name, name), os.path.join(d, name, name + ".exe")):
            if os.path.isfile(candidate):
                return candidate
    found = shutil.which(name)
    if found:
        return found
    plat = _platform()
    for d in EXTRA_DIRS.get(plat, []):
        for candidate in (name, name + ".exe", f"{name}(-k).exe"):
            p = os.path.join(d, candidate)
            if os.path.isfile(p):
                return p
    if plat == "win32" and name == "MpCmdRun":
        p = os.path.expandvars(r"%ProgramFiles%\Windows Defender\MpCmdRun.exe")
        if os.path.isfile(p):
            return p
        latest = sorted(glob.glob(r"C:\ProgramData\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe"))
        return latest[-1] if latest else None
    return None


def tool_command(path: str) -> list[str]:
    """Command to run a tool: the Perl version of ExifTool (macOS) goes through perl
    if the file is not executable."""
    if path.lower().endswith(".exe") or os.access(path, os.X_OK):
        return [path]
    return ["perl", path]


def hidden_window_flags() -> dict:
    """Stop a black console window flashing up on Windows."""
    if sys.platform.startswith("win"):
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)}
    return {}
