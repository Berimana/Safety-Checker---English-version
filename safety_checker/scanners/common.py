"""Checks based on the file's name and on whether its name matches its content.

Catches classic tricks: "invoice.pdf.exe", hidden right-to-left characters,
programs renamed as photos, and file types that ordinary users never need.
"""

from __future__ import annotations

import re

from ..identify import DOCUMENT_EXTENSIONS, EXECUTABLE_FAMILIES, EXPECTED
from ..report import Level

SRC = "File name & type check"

# Script and program types that are almost only ever used by attackers
# when they reach a normal home user.
ATTACK_EXT = {
    "scr": "screensaver program", "pif": "old Windows program", "hta": "HTML program",
    "js": "JavaScript program", "jse": "encoded JavaScript program",
    "vbs": "VBScript program", "vbe": "encoded VBScript program",
    "wsf": "Windows script", "wsh": "Windows script settings",
    "cpl": "Control Panel program", "msc": "management console file",
    "xll": "Excel add-in program", "scf": "Windows Explorer command file",
    "settingcontent-ms": "Windows settings shortcut", "library-ms": "Windows library file",
    "search-ms": "Windows search link", "iqy": "Excel web query", "slk": "Excel link file",
    "appref-ms": "app installer reference", "application": "app installer",
}

# Normal program/installer types: fine if you downloaded them yourself.
PROGRAM_EXT = {
    "exe": "Windows program", "msi": "Windows installer", "msix": "Windows installer",
    "appx": "Windows installer", "dll": "Windows program library", "com": "Windows program",
    "bat": "Windows batch script", "cmd": "Windows batch script",
    "ps1": "PowerShell script", "psm1": "PowerShell script", "vb": "Visual Basic script",
    "reg": "Windows registry change", "inf": "Windows setup file", "chm": "Windows help file",
    "sh": "shell script", "command": "Mac script", "tool": "Mac script",
    "app": "Mac application", "pkg": "Mac installer", "mpkg": "Mac installer",
    "scpt": "AppleScript", "applescript": "AppleScript", "workflow": "Automator workflow",
    "deb": "Linux installer", "rpm": "Linux installer", "run": "Linux installer",
    "appimage": "Linux program", "jar": "Java program", "apk": "Android app",
    "py": "Python script", "pl": "Perl script", "lnk": "Windows shortcut",
}

DISK_IMAGE_EXT = {"iso", "img", "vhd", "vhdx"}

MACRO_EXT = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm"}

IMAGE_FAMILIES = {"jpeg", "png", "gif", "bmp", "tiff", "webp", "ico", "heic"}

BIDI_CHARS = "‮‭‪‫‏‎⁦⁧⁨"


def scan(ctx) -> None:
    name = ctx.name
    ext = ctx.ext
    parts = name.lower().rstrip(". ").split(".")

    # 1. Hidden direction-changing characters: "photo‮gpj.exe" shows as "photoexe.jpg"
    if any(c in name for c in BIDI_CHARS):
        ctx.add(Level.DANGER, "The file name hides its real type",
                "The name contains invisible characters that reverse the text, so a "
                "program can look like a photo or a document. Real files never do this.",
                SRC, f"Name (escaped): {name.encode('unicode_escape').decode()}")

    # 2. Double extension: "invoice.pdf.exe"
    risky_last = ext in ATTACK_EXT or ext in PROGRAM_EXT
    if len(parts) >= 3 and parts[-2] in DOCUMENT_EXTENSIONS and risky_last:
        ctx.add(Level.DANGER, f"A program disguised as a .{parts[-2]} file",
                f"The name ends in \".{parts[-2]}.{ext}\". It looks like a document, but "
                f"the real type is the last part: \".{ext}\" ({_what(ext)}). This is a very "
                "common trick to make people run a virus.", SRC)

    # 3. Lots of spaces to push the real extension out of view
    if re.search(r"[ _　⠀]{6,}\.[a-z0-9]{2,5}$", name.lower()) and risky_last:
        ctx.add(Level.DANGER, "The real file type is pushed out of view",
                "The name contains many spaces before the ending, so that the real "
                f"type (.{ext}) is hidden from view.", SRC)

    # 4. Name does not match the content
    expected = EXPECTED.get(ext)
    fam = ctx.family
    if fam in EXECUTABLE_FAMILIES and (ext in DOCUMENT_EXTENSIONS or (expected and fam not in expected)):
        ctx.add(Level.DANGER, f"A program pretending to be a .{ext} file",
                f"The name says this is a .{ext} file, but inside it is really a "
                f"{ctx.ftype.description.lower()}. Opening it could install a virus.",
                SRC, f"Detected content: {ctx.ftype.description}")
    elif expected and fam not in expected and fam not in ("empty",):
        if fam in IMAGE_FAMILIES and expected & IMAGE_FAMILIES:
            ctx.add(Level.INFO, "The picture format does not match its name",
                    f"The name ends in .{ext}, but it is really a "
                    f"{ctx.ftype.description}. This is common and harmless.", SRC)
        elif fam in ("html", "svg") and ext in DOCUMENT_EXTENSIONS:
            ctx.add(Level.WARNING, f"A web page pretending to be a .{ext} file",
                    f"The name says .{ext}, but the content is a {ctx.ftype.description}, "
                    "which can contain links or code. Fake documents like this are often "
                    "used to steal passwords.", SRC)
        else:
            ctx.add(Level.NOTICE, "The file's name does not match its content",
                    f"The name ends in .{ext}, but the content looks like a "
                    f"{ctx.ftype.description}. It may just have been renamed, but "
                    "be careful.", SRC, f"Detected content: {ctx.ftype.description}")

    # 5. Types ordinary people almost never receive legitimately
    if ext in ATTACK_EXT and fam not in EXECUTABLE_FAMILIES:
        ctx.add(Level.DANGER, f"This is a {ATTACK_EXT[ext]} (.{ext})",
                f"Files ending in .{ext} run commands on your computer as soon as they "
                "are opened. They are rarely used for anything other than attacks when "
                "they arrive by email, message or download.", SRC)
    elif ext in PROGRAM_EXT and fam not in EXECUTABLE_FAMILIES:
        ctx.add(Level.WARNING, f"This is a {PROGRAM_EXT[ext]} (.{ext})",
                "Opening this file runs it like a program, which can change your "
                "computer. Only open it if you deliberately downloaded it from the "
                "official website of a program you know.", SRC)
    elif ext in DISK_IMAGE_EXT and fam not in ("iso",):
        ctx.add(Level.WARNING, f"This is a disk image (.{ext})",
                "Disk image files are sometimes used to sneak programs past "
                "protections. Be careful if you received it by email.", SRC)
    elif ext in MACRO_EXT:
        ctx.add(Level.NOTICE, "This document type can contain macros",
                f"Files ending in .{ext} are allowed to contain macros (small programs). "
                "If the document asks you to \"Enable content\" or \"Enable macros\", "
                "do not click it.", SRC)

    if fam == "empty":
        ctx.add(Level.NOTICE, "The file is empty",
                "This file contains nothing at all. It cannot harm you, but it may be "
                "broken or not what you expected.", SRC)


def _what(ext: str) -> str:
    return ATTACK_EXT.get(ext) or PROGRAM_EXT.get(ext) or "a program"
