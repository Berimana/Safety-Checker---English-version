"""binwalk-style search for files hidden inside other files: a Windows program
tucked inside a document, or a ZIP archive glued to the end of a picture."""

from __future__ import annotations

import re

from ..report import Level

SRC = "Hidden content check"
PE_STUB = re.compile(rb"MZ.{0,200}?This program (cannot|must) be run", re.S)
SKIP_FAMILIES = {"exe_pe", "exe_elf", "exe_macho", "java", "apk", "zip", "tar", "gzip",
                 "bzip2", "xz", "7z", "rar", "iso", "dmg", "ooxml", "odf"}
CARRIER_FAMILIES = {"jpeg", "png", "gif", "bmp", "tiff", "webp", "pdf", "mp3", "mp4",
                    "riff", "ogg", "flac", "text", "rtf", "html", "svg"}


def scan(ctx) -> None:
    if ctx.family in SKIP_FAMILIES or ctx.ext in ("msi", "msp", "exe", "dll"):
        return
    data = ctx.data
    m = PE_STUB.search(data, 1)
    if m:
        ctx.add(Level.DANGER, "A Windows program is hidden inside this file",
                "A complete program was found hidden inside this file. Real documents, "
                "pictures and music files never contain programs.", SRC,
                f"Program header found at byte offset {m.start()}")

    if ctx.family in CARRIER_FAMILIES:
        off = data.find(b"PK\x03\x04", 1)
        if off != -1 and b"PK\x05\x06" in data[off:]:
            ctx.add(Level.NOTICE, "Another archive is hidden inside this file",
                    "A ZIP archive was found glued inside this file. This is unusual for "
                    "this type of file. Its contents were checked too.", SRC,
                    f"ZIP data starts at byte offset {off}")
            ctx.engine.scan_embedded(ctx, "hidden.zip", data[off:], "Hidden inside the file")
