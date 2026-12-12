"""Programs, shortcuts, disk images and OneNote files - the things that can run
code directly when double-clicked."""

from __future__ import annotations

import re
import struct

from ..report import Level

SRC = "Program check"

LOLBINS = re.compile(
    rb"(powershell|pwsh|cmd\.exe|mshta|wscript|cscript|rundll32|regsvr32|certutil|"
    rb"bitsadmin|curl(\.exe)?\s|msiexec|forfiles|conhost|wmic|schtasks)", re.I)

RISKY_INNER = re.compile(
    rb"[\w\- ]{1,64}\.(exe|scr|pif|com|bat|cmd|vbs|vbe|js|jse|wsf|hta|lnk|ps1|msi|dll|cpl)(;1)?\b",
    re.I)


def scan(ctx) -> None:
    fam = ctx.family
    disguised = any(f.level == Level.DANGER for f in ctx.report.findings)
    if disguised and fam in ("exe_pe", "exe_elf", "exe_macho", "java", "apk"):
        return  # already flagged as a program in disguise; "only run it if..." would confuse
    if fam == "exe_pe":
        _pe(ctx)
    elif fam == "exe_elf":
        ctx.add(Level.WARNING, "This is a Linux program",
                "Opening it runs a program. Only run programs you deliberately downloaded "
                "from a source you trust.", SRC)
    elif fam == "exe_macho":
        ctx.add(Level.WARNING, "This is a Mac program",
                "Opening it runs a program. Only run programs you deliberately downloaded "
                "from the App Store or the official website of the program.", SRC)
    elif fam == "java":
        ctx.add(Level.WARNING, "This is a Java program",
                "Java programs can do anything on your computer. They are a frequent way "
                "to deliver viruses by email. Only open it if you expected it.", SRC)
    elif fam == "apk":
        ctx.add(Level.WARNING, "This is an Android app installer",
                "Apps installed from files (instead of the Google Play Store) are a common "
                "way to install spying or banking-theft apps on phones. Only install apps "
                "from the official store.", SRC)
    elif fam == "shortcut_lnk":
        _lnk(ctx)
    elif fam == "iso":
        _disk_image(ctx, "disk image (ISO)")
    elif fam == "dmg":
        ctx.add(Level.WARNING, "This is a Mac disk image (DMG)",
                "DMG files are used to install Mac programs. Only open it if you "
                "downloaded it yourself from the official website of the program.", SRC)
    elif fam == "onenote":
        _onenote(ctx)


def _pe(ctx) -> None:
    data = ctx.data
    kind = "program"
    signed = None
    tech = []
    try:
        pe_off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[pe_off:pe_off + 4] == b"PE\x00\x00":
            characteristics = struct.unpack_from("<H", data, pe_off + 22)[0]
            if characteristics & 0x2000:
                kind = "program library (DLL)"
            opt = pe_off + 24
            magic = struct.unpack_from("<H", data, opt)[0]
            dd = opt + (96 if magic == 0x10B else 112)  # data directories
            sec_rva, sec_size = struct.unpack_from("<II", data, dd + 4 * 8)
            signed = sec_size > 0
            tech.append(f"PE32{'+' if magic == 0x20B else ''}, characteristics=0x{characteristics:04x}")
            tech.append(f"Authenticode signature present: {signed}")
    except (struct.error, IndexError):
        tech.append("PE header could not be parsed (damaged or unusual program)")
    extra = ""
    if signed is False:
        extra = " It has no digital signature, so its publisher cannot be verified."
    ctx.add(Level.WARNING, f"This is a Windows {kind}",
            "Opening it runs a program that can change your computer." + extra +
            " Only run it if you deliberately downloaded it from the official website "
            "of a program you know.", SRC, "\n".join(tech))


def _utf16_strings(data: bytes, minimum: int = 4) -> list[str]:
    out = []
    for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % minimum, data):
        out.append(m.group().decode("utf-16le", errors="ignore"))
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % (minimum + 2), data):
        out.append(m.group().decode("latin-1"))
    return out


def _lnk(ctx) -> None:
    strings = _utf16_strings(ctx.data[:65536])
    joined = " | ".join(strings)[:2000]
    if LOLBINS.search(joined.encode("utf-8", "ignore")) or re.search(r"https?://", joined, re.I):
        ctx.add(Level.DANGER, "A shortcut that secretly runs commands",
                "This Windows shortcut starts a system tool (such as PowerShell or the "
                "command prompt) or downloads something from the internet. Shortcuts "
                "like this are a well-known way to install viruses.", SRC,
                f"Strings found in shortcut: {joined}")
    else:
        ctx.add(Level.WARNING, "This is a Windows shortcut",
                "Shortcuts open another file or program. Shortcuts received by email or "
                "in a download are often used to start viruses.", SRC,
                f"Strings found in shortcut: {joined}")


def _disk_image(ctx, what: str) -> None:
    inner = sorted({m.group().decode("latin-1").strip() for m in
                    RISKY_INNER.finditer(ctx.data[:16 * 1024 * 1024])})[:10]
    if inner:
        ctx.add(Level.DANGER, f"A {what} that contains programs",
                "This disk image contains programs or scripts. Attackers send programs "
                "inside disk images to get past security warnings.", SRC,
                "Files inside: " + ", ".join(inner))
    else:
        ctx.add(Level.WARNING, f"This is a {what}",
                "Disk images are sometimes used to sneak programs past security "
                "protections. Only open it if you expected it.", SRC)


def _onenote(ctx) -> None:
    data = ctx.data
    risky = RISKY_INNER.search(data) or b"This program cannot be run" in data \
        or re.search(rb"<hta:application|WScript\.Shell", data, re.I)
    if risky:
        ctx.add(Level.DANGER, "A OneNote notebook hiding a program",
                "This notebook contains an attached program or script. Fake OneNote "
                "files that ask you to \"double-click to view\" are a known way to "
                "install viruses.", SRC)
    else:
        ctx.add(Level.NOTICE, "This is a OneNote notebook",
                "If the notebook shows a button saying \"Double click to view file\", "
                "do not click it.", SRC)
