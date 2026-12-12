"""Adds / removes "Scan with Safety Checker" in the right-click menu.

- Windows : Explorer context menu for files and folders (per user, no admin needed)
- macOS   : a Finder Quick Action ("Services") in ~/Library/Services
- Linux   : Nautilus/GNOME Files, Nemo, Caja, Dolphin (KDE) and Thunar
"""

from __future__ import annotations

import os
import plistlib
import shlex
import shutil
import stat
import subprocess
import sys
import uuid

from . import APP_NAME, MENU_LABEL

HOME = os.path.expanduser("~")


# --------------------------------------------------------------------------- command

def _launcher_script() -> str:
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "safety_checker_launcher.py")


def app_command() -> list[str]:
    """The command that starts Safety Checker (packaged app or source checkout)."""
    if getattr(sys, "frozen", False):
        return [sys.executable]
    python = os.path.abspath(sys.executable)
    if sys.platform.startswith("win"):
        pyw = os.path.join(os.path.dirname(python), "pythonw.exe")
        python = pyw if os.path.exists(pyw) else python
    return [python, _launcher_script()]


def mac_app_bundle() -> str | None:
    exe = sys.executable
    marker = ".app/Contents/MacOS/"
    if getattr(sys, "frozen", False) and marker in exe:
        return exe[: exe.index(marker) + 4]
    return None


# --------------------------------------------------------------------------- Windows

WIN_KEYS = [r"Software\Classes\*\shell\SafetyChecker",
            r"Software\Classes\Directory\shell\SafetyChecker"]


def _win_install() -> tuple[bool, str]:
    import winreg
    cmd = " ".join(f'"{c}"' for c in app_command()) + ' "%1"'
    icon = app_command()[0] if getattr(sys, "frozen", False) else ""
    for key in WIN_KEYS:
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key) as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, MENU_LABEL)
            winreg.SetValueEx(k, "MUIVerb", 0, winreg.REG_SZ, MENU_LABEL)
            if icon:
                winreg.SetValueEx(k, "Icon", 0, winreg.REG_SZ, icon)
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key + r"\command") as k:
            winreg.SetValueEx(k, "", 0, winreg.REG_SZ, cmd)
    return True, (f"\"{MENU_LABEL}\" was added to the right-click menu. On Windows 11 it "
                  "appears under \"Show more options\".")


def _win_uninstall() -> tuple[bool, str]:
    import winreg
    for key in WIN_KEYS:
        for sub in (key + r"\command", key):
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, sub)
            except FileNotFoundError:
                pass
    return True, f"\"{MENU_LABEL}\" was removed from the right-click menu."


def _win_installed() -> bool:
    import winreg
    # the (administrator) installer writes for the whole computer; the app's button
    # writes for the current user
    for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
        try:
            winreg.OpenKey(hive, WIN_KEYS[0] + r"\command").Close()
            return True
        except OSError:
            continue
    return False


# --------------------------------------------------------------------------- macOS

MAC_WORKFLOW = os.path.join(HOME, "Library", "Services", f"{MENU_LABEL}.workflow")


def _mac_shell_command() -> str:
    bundle = mac_app_bundle()
    if bundle:
        return f'open -n -a {shlex.quote(bundle)} --args "$@"'
    cmd = " ".join(shlex.quote(c) for c in app_command())
    return f'{cmd} "$@" >/dev/null 2>&1 &'


def _mac_install() -> tuple[bool, str]:
    contents = os.path.join(MAC_WORKFLOW, "Contents")
    os.makedirs(contents, exist_ok=True)
    info = {
        "NSServices": [{
            "NSBackgroundColorName": "background",
            "NSIconName": "NSActionTemplate",
            "NSMenuItem": {"default": MENU_LABEL},
            "NSMessage": "runWorkflowAsService",
            "NSRequiredContext": {"NSApplicationIdentifier": "com.apple.finder"},
            "NSSendFileTypes": ["public.item"],
        }]
    }
    with open(os.path.join(contents, "Info.plist"), "wb") as fh:
        plistlib.dump(info, fh)
    action_uuid, in_uuid, out_uuid = (str(uuid.uuid4()).upper() for _ in range(3))
    workflow = {
        "AMApplicationBuild": "523",
        "AMApplicationVersion": "2.10",
        "AMDocumentVersion": "2",
        "actions": [{
            "action": {
                "AMAccepts": {"Container": "List", "Optional": True, "Types": ["com.apple.cocoa.string"]},
                "AMActionVersion": "2.0.3",
                "AMApplication": ["Automator"],
                "AMParameterProperties": {"COMMAND_STRING": {}, "CheckedForUserDefaultShell": {},
                                          "inputMethod": {}, "shell": {}, "source": {}},
                "AMProvides": {"Container": "List", "Types": ["com.apple.cocoa.string"]},
                "ActionBundlePath": "/System/Library/Automator/Run Shell Script.action",
                "ActionName": "Run Shell Script",
                "ActionParameters": {
                    "COMMAND_STRING": _mac_shell_command(),
                    "CheckedForUserDefaultShell": True,
                    "inputMethod": 1,          # pass selected files as arguments
                    "shell": "/bin/zsh",
                    "source": "",
                },
                "BundleIdentifier": "com.apple.RunShellScript",
                "CFBundleVersion": "2.0.3",
                "CanShowSelectedItemsWhenRun": False,
                "CanShowWhenRun": True,
                "Category": ["AMCategoryUtilities"],
                "Class Name": "RunShellScriptAction",
                "InputUUID": in_uuid,
                "Keywords": ["Shell", "Script", "Command", "Run", "Unix"],
                "OutputUUID": out_uuid,
                "UUID": action_uuid,
                "UnlocalizedApplications": ["Automator"],
                "arguments": {},
                "isViewVisible": 1,
                "location": "309.000000:253.000000",
            },
            "isViewVisible": 1,
        }],
        "connectors": {},
        "workflowMetaData": {
            "serviceInputTypeIdentifier": "com.apple.Automator.fileSystemObject",
            "serviceOutputTypeIdentifier": "com.apple.Automator.nothing",
            "serviceProcessesInput": 0,
            "workflowTypeIdentifier": "com.apple.Automator.servicesMenu",
        },
    }
    with open(os.path.join(contents, "document.wflow"), "wb") as fh:
        plistlib.dump(workflow, fh)
    subprocess.run(["/System/Library/CoreServices/pbs", "-update"], capture_output=True)
    return True, (f"\"{MENU_LABEL}\" was added. Right-click a file in Finder and look under "
                  "\"Quick Actions\" (or \"Services\"). If it does not appear, enable it in "
                  "System Settings > Keyboard > Keyboard Shortcuts > Services.")


def _mac_uninstall() -> tuple[bool, str]:
    shutil.rmtree(MAC_WORKFLOW, ignore_errors=True)
    subprocess.run(["/System/Library/CoreServices/pbs", "-update"], capture_output=True)
    return True, f"\"{MENU_LABEL}\" was removed from Finder."


# --------------------------------------------------------------------------- Linux

def _linux_paths() -> dict[str, str]:
    data = os.environ.get("XDG_DATA_HOME") or os.path.join(HOME, ".local", "share")
    config = os.environ.get("XDG_CONFIG_HOME") or os.path.join(HOME, ".config")
    return {
        "nautilus": os.path.join(data, "nautilus", "scripts", MENU_LABEL),
        "caja": os.path.join(config, "caja", "scripts", MENU_LABEL),
        "nemo": os.path.join(data, "nemo", "actions", "safety-checker.nemo_action"),
        "dolphin": os.path.join(data, "kio", "servicemenus", "safety-checker.desktop"),
        "desktop": os.path.join(data, "applications", "safety-checker.desktop"),
        "thunar": os.path.join(config, "Thunar", "uca.xml"),
    }


def _desktop_exec() -> str:
    return " ".join('"' + c.replace('"', '\\"') + '"' for c in app_command())


def _write(path: str, text: str, executable: bool = False) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)
    if executable:
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


THUNAR_ACTION = """<action>
\t<icon>{icon}</icon>
\t<name>{label}</name>
\t<unique-id>safety-checker</unique-id>
\t<command>{cmd} %F</command>
\t<description>Check files before opening them</description>
\t<patterns>*</patterns>
\t<directories/><audio-files/><image-files/><other-files/><text-files/><video-files/>
</action>
"""


def _linux_icon() -> str:
    from . import asset_path
    return asset_path("icon.png") or "security-high"


def _linux_install() -> tuple[bool, str]:
    p = _linux_paths()
    icon = _linux_icon()
    cmd_sh = " ".join(shlex.quote(c) for c in app_command())
    script = f'#!/bin/sh\n# {MENU_LABEL}\nexec {cmd_sh} "$@"\n'
    _write(p["nautilus"], script, executable=True)
    _write(p["caja"], script, executable=True)
    exe = _desktop_exec()
    _write(p["nemo"], f"[Nemo Action]\nName={MENU_LABEL}\nComment=Check files before opening them\n"
                      f"Exec={exe} %F\nIcon-Name={icon}\nSelection=notnone\nExtensions=any;\n")
    _write(p["dolphin"], "[Desktop Entry]\nType=Service\nMimeType=all/all;inode/directory;\n"
                         "Actions=scan;\nX-KDE-ServiceTypes=KonqPopupMenu/Plugin\n\n"
                         f"[Desktop Action scan]\nName={MENU_LABEL}\nIcon={icon}\nExec={exe} %F\n",
           executable=True)
    _write(p["desktop"], f"[Desktop Entry]\nType=Application\nName={APP_NAME}\n"
                         "Comment=Check files before opening them\n"
                         f"Exec={exe} %F\nIcon={icon}\nTerminal=false\nCategories=Utility;Security;\n"
                         "MimeType=application/octet-stream;application/pdf;application/zip;"
                         "text/plain;text/html;image/jpeg;image/png;message/rfc822;\n")
    # Thunar keeps all custom actions in one XML file: add ours if missing
    if os.path.exists(p["thunar"]) or shutil.which("thunar"):
        xml = open(p["thunar"], encoding="utf-8").read() if os.path.exists(p["thunar"]) else \
            '<?xml version="1.0" encoding="UTF-8"?>\n<actions>\n</actions>\n'
        if "safety-checker" not in xml:
            xml = xml.replace("</actions>", THUNAR_ACTION.format(label=MENU_LABEL, cmd=cmd_sh, icon=icon) + "</actions>")
            _write(p["thunar"], xml)
    if shutil.which("update-desktop-database"):
        subprocess.run(["update-desktop-database", os.path.dirname(p["desktop"])], capture_output=True)
    return True, (f"\"{MENU_LABEL}\" was added to the right-click menu of GNOME Files "
                  "(under \"Scripts\"), Nemo, Caja, Dolphin and Thunar. You may need to close "
                  "and reopen the file manager.")


def _linux_uninstall() -> tuple[bool, str]:
    p = _linux_paths()
    for key in ("nautilus", "caja", "nemo", "dolphin", "desktop"):
        try:
            os.remove(p[key])
        except FileNotFoundError:
            pass
    if os.path.exists(p["thunar"]):
        xml = open(p["thunar"], encoding="utf-8").read()
        marker = xml.find("<unique-id>safety-checker</unique-id>")
        if marker != -1:
            start = xml.rfind("<action>", 0, marker)
            end = xml.find("</action>", marker) + len("</action>\n")
            _write(p["thunar"], xml[:start] + xml[end:])
    return True, f"\"{MENU_LABEL}\" was removed from the right-click menu."


# --------------------------------------------------------------------------- public

def install_menu() -> tuple[bool, str]:
    try:
        if sys.platform.startswith("win"):
            return _win_install()
        if sys.platform == "darwin":
            return _mac_install()
        return _linux_install()
    except Exception as e:
        return False, f"Could not add the menu entry: {e}"


def uninstall_menu() -> tuple[bool, str]:
    try:
        if sys.platform.startswith("win"):
            return _win_uninstall()
        if sys.platform == "darwin":
            return _mac_uninstall()
        return _linux_uninstall()
    except Exception as e:
        return False, f"Could not remove the menu entry: {e}"


def is_menu_installed() -> bool:
    try:
        if sys.platform.startswith("win"):
            return _win_installed()
        if sys.platform == "darwin":
            return os.path.exists(os.path.join(MAC_WORKFLOW, "Contents", "document.wflow"))
        return os.path.exists(_linux_paths()["nautilus"]) or os.path.exists(_linux_paths()["nemo"])
    except Exception:
        return False
