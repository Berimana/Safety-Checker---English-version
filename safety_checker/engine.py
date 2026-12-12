"""Runs every checker on a file and collects the results into a FileReport."""

from __future__ import annotations

import hashlib
import os
import shutil
import tempfile
import traceback
from dataclasses import dataclass, field
from typing import Callable

from .identify import FileType, identify
from .report import FileReport, Level

MAX_ANALYSIS_BYTES = 64 * 1024 * 1024   # content checks look at the first 64 MB
MAX_FILES_IN_FOLDER = 1000
MAX_ARCHIVE_DEPTH = 3

Progress = Callable[[str], None]


@dataclass
class ScanContext:
    path: str
    name: str
    size: int
    data: bytes
    truncated: bool
    ftype: FileType
    depth: int
    report: FileReport
    engine: "Engine"
    _text: str | None = field(default=None, repr=False)

    @property
    def ext(self) -> str:
        base = self.name.rstrip(". ").lower()
        return base.rsplit(".", 1)[-1] if "." in base else ""

    @property
    def family(self) -> str:
        return self.ftype.family

    def add(self, level: Level, title: str, explanation: str, source: str,
            technical: str = "", location: str = "") -> None:
        self.report.add(level, title, explanation, source, technical, location)

    def text(self) -> str:
        """The file content as text (best effort)."""
        if self._text is None:
            raw = self.data
            if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                self._text = raw.decode("utf-16", errors="replace")
            else:
                try:
                    self._text = raw.decode("utf-8")
                except UnicodeDecodeError:
                    self._text = raw.decode("latin-1")
        return self._text


class Engine:
    def __init__(self, use_external_tools: bool = True, progress: Progress | None = None):
        self.use_external_tools = use_external_tools
        self.progress = progress or (lambda msg: None)
        self.clamav_results: dict | None = None   # grouped ClamAV results (see scan_paths)
        self.clamav_unavailable = False
        from . import scanners
        self.scanners = scanners.all_scanners()

    # ------------------------------------------------------------------ public
    def scan_paths(self, paths: list[str]) -> list[FileReport]:
        files: list[str] = []
        for p in paths:
            if os.path.isdir(p):
                for root, dirs, names in os.walk(p):
                    dirs.sort()
                    for n in sorted(names):
                        files.append(os.path.join(root, n))
                        if len(files) >= MAX_FILES_IN_FOLDER:
                            break
            else:
                files.append(p)
        files = files[:MAX_FILES_IN_FOLDER]
        if self.use_external_tools:
            # ClamAV takes 10-30 s to load its virus list: one pass for all files
            from .scanners.antivirus import clamav_batch
            from .scanners.tools import find_tool
            if find_tool("clamscan") or find_tool("clamdscan"):
                self.progress("ClamAV antivirus scan in progress (up to a minute)...")
                self.clamav_results = clamav_batch(files)
                self.clamav_unavailable = self.clamav_results is None
        reports = []
        for i, f in enumerate(files, 1):
            self.progress(f"Checking file {i} of {len(files)}: {os.path.basename(f)}")
            reports.append(self.scan_file(f))
        return reports

    def scan_file(self, path: str, display_name: str | None = None, depth: int = 0) -> FileReport:
        name = display_name or os.path.basename(path)
        report = FileReport(path=path, name=name)
        try:
            report.size = os.path.getsize(path)
            report.sha256, data, truncated = self._read(path, report.size)
        except OSError as e:
            report.error = f"The file could not be read ({e.strerror or e})."
            report.add(Level.NOTICE, "This file could not be read",
                       "Safety Checker could not open the file, so it could not be checked. "
                       "It may have been moved, deleted or be protected.", "Safety Checker")
            return report

        ident_data = data
        if truncated:
            with open(path, "rb") as fh:
                fh.seek(max(0, report.size - 512))
                ident_data = data + fh.read()
        ftype = identify(ident_data, report.size)
        report.kind = ftype.description
        ctx = ScanContext(path, name, report.size, data, truncated, ftype, depth, report, self)

        for scanner in self.scanners:
            if not scanner.applies(ctx):
                continue
            if scanner.external and (not self.use_external_tools or depth > 0):
                continue
            try:
                ran = scanner.run(ctx)
                if ran is not False and scanner.label not in report.checks:
                    report.checks.append(scanner.label)
            except Exception:
                report.add(Level.INFO, f"The {scanner.label} check could not finish",
                           "One of the checks stopped because of an unexpected problem. "
                           "The other checks still ran.", scanner.label,
                           traceback.format_exc(limit=3))
        return report

    def scan_embedded(self, ctx: ScanContext, member_name: str, data: bytes,
                      container: str) -> None:
        """Scan a file found inside another one (archive member, email
        attachment, embedded PDF file) and copy its findings to the parent."""
        if ctx.depth + 1 > MAX_ARCHIVE_DEPTH:
            return
        tmpdir = tempfile.mkdtemp(prefix="safetychecker-")
        try:
            safe = "".join(c if c.isalnum() or c in "._- " else "_"
                           for c in os.path.basename(member_name.replace("\\", "/")))
            tmp = os.path.join(tmpdir, safe or "embedded")
            with open(tmp, "wb") as fh:
                fh.write(data)
            sub = self.scan_file(tmp, display_name=os.path.basename(member_name) or safe,
                                 depth=ctx.depth + 1)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)
        label = member_name.replace("\\", "/").strip("/") or "embedded file"
        for f in sub.findings:
            if f.level == Level.INFO:
                continue
            where = label + (" > " + f.location if f.location else "")
            ctx.add(f.level, f.title, f.explanation, f.source, f.technical,
                    location=f"{container}: {where}" if ctx.depth == 0 else where)

    # ---------------------------------------------------------------- helpers
    @staticmethod
    def _read(path: str, size: int) -> tuple[str, bytes, bool]:
        h = hashlib.sha256()
        chunks = []
        kept = 0
        with open(path, "rb") as fh:
            while True:
                block = fh.read(1024 * 1024)
                if not block:
                    break
                h.update(block)
                if kept < MAX_ANALYSIS_BYTES:
                    chunks.append(block[: MAX_ANALYSIS_BYTES - kept])
                    kept += len(chunks[-1])
        return h.hexdigest(), b"".join(chunks), size > MAX_ANALYSIS_BYTES
