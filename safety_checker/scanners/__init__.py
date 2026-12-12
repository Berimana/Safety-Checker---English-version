"""All the individual checkers. Each module exposes a `scan(ctx)` function."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable


@dataclass(frozen=True)
class Scanner:
    label: str                         # name shown under "Checked by"
    families: frozenset[str] | None    # None = every file
    run: Callable                      # run(ctx) -> None | False (False = did not run)
    external: bool = False             # uses an outside program (antivirus)

    def applies(self, ctx) -> bool:
        return self.families is None or ctx.family in self.families


def all_scanners() -> list[Scanner]:
    from . import (antivirus, archives, common, documents, embedded, executables,
                   images, pdf, textual, yara_rules)

    ARCHIVES = {"zip", "gzip", "tar", "bzip2", "xz", "7z", "rar"}
    ALL_FAMILIES = {"text", "html", "svg", "xml", "email", "pdf", "ole", "ooxml", "odf", "rtf",
                    "jpeg", "png", "gif", "bmp", "tiff", "webp", "ico", "heic", "exe_pe",
                    "exe_elf", "exe_macho", "java", "apk", "shortcut_lnk", "iso", "dmg",
                    "onenote", "riff", "mp4", "mp3", "ogg", "flac", "unknown", "empty"} | ARCHIVES
    text_like = frozenset({"text", "html", "svg", "xml", "email"})
    return [
        Scanner("File name & type check", None, common.scan),
        Scanner("Program check", frozenset({"exe_pe", "exe_elf", "exe_macho", "java", "apk",
                                            "shortcut_lnk", "iso", "dmg", "onenote"}),
                executables.scan),
        Scanner("PDF check (pdfid)", frozenset({"pdf"}), pdf.scan),
        Scanner("Office check (oletools)", frozenset({"ole", "ooxml", "odf", "rtf"}),
                documents.scan),
        Scanner("Image check", frozenset({"jpeg", "png", "gif", "bmp", "tiff", "webp",
                                          "ico", "heic"}), images.scan),
        Scanner("Web page, email & scam check", text_like, textual.scan),
        Scanner("Archive check", frozenset({"zip", "gzip", "tar", "bzip2", "xz", "7z",
                                            "rar"}), archives.scan),
        Scanner("Hidden content check", None, embedded.scan),
        # archives are skipped here: every file inside them is scanned on its own
        Scanner("Malware patterns (YARA)", frozenset(ALL_FAMILIES - ARCHIVES), yara_rules.scan),
        Scanner("ClamAV antivirus", None, antivirus.scan_clamav, external=True),
        Scanner("Microsoft Defender", None, antivirus.scan_defender, external=True),
    ]
