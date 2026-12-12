"""Data model for scan results and the plain-language verdicts shown to users."""

from __future__ import annotations

import enum
from dataclasses import dataclass, field


class Level(enum.IntEnum):
    """How serious a single finding is.

    INFO findings are shown under "Good to know" and never change the colour.
    """

    INFO = 0
    NOTICE = 1   # yellow - not dangerous, just worth knowing
    WARNING = 2  # orange - could be risky
    DANGER = 3   # red    - virus, hidden program, scam or attack


class Verdict(enum.Enum):
    SAFE = "green"
    NOTICE = "yellow"
    WARNING = "orange"
    DANGER = "red"


@dataclass(frozen=True)
class VerdictText:
    label: str      # short word, so the result never relies on colour alone
    headline: str
    summary: str
    advice: str


VERDICT_TEXT: dict[Verdict, VerdictText] = {
    Verdict.DANGER: VerdictText(
        label="DANGER",
        headline="Dangerous - do not open this file",
        summary="Safety Checker found signs that this file is harmful: "
                "a virus, a hidden program, an attack or a scam.",
        advice="Do not open this file. Delete it. If it came by email or message, "
               "do not reply and do not click any link in it. If you were expecting "
               "it, call the sender on a number you already know to check.",
    ),
    Verdict.WARNING: VerdictText(
        label="CAUTION",
        headline="Be careful - this file could be risky",
        summary="This file has features that are often used in attacks or scams, "
                "although it may also be harmless.",
        advice="Only open it if you were expecting it from someone you trust. "
               "If you are not sure, ask a family member or someone you trust "
               "before opening it.",
    ),
    Verdict.NOTICE: VerdictText(
        label="NOTE",
        headline="Probably fine - please read the notes",
        summary="Nothing dangerous was found, but there are a few things you "
                "should know about this file.",
        advice="You can open this file. Read the notes below; they are for your "
               "information only.",
    ),
    Verdict.SAFE: VerdictText(
        label="SAFE",
        headline="Looks safe to open",
        summary="Safety Checker found no virus, no hidden program and no sign "
                "of a scam in this file.",
        advice="You can open this file. As always, stay careful with files you "
               "were not expecting.",
    ),
}

LEVEL_WORD = {
    Level.DANGER: "Danger",
    Level.WARNING: "Caution",
    Level.NOTICE: "Note",
    Level.INFO: "Info",
}


@dataclass
class Finding:
    level: Level
    title: str
    explanation: str
    source: str          # which checker / tool produced it
    technical: str = ""  # details for a helper or technician
    location: str = ""   # file inside an archive / attachment, e.g. "invoice.zip > bill.js"


@dataclass
class FileReport:
    path: str
    name: str
    size: int = 0
    kind: str = "Unknown file"
    sha256: str = ""
    findings: list[Finding] = field(default_factory=list)
    checks: list[str] = field(default_factory=list)  # tools that looked at the file
    error: str = ""

    def add(self, level: Level, title: str, explanation: str, source: str,
            technical: str = "", location: str = "") -> None:
        # avoid showing the same message twice (several tools can agree)
        for f in self.findings:
            if f.title == title and f.level == level and f.location == location:
                if technical and technical not in f.technical:
                    f.technical = (f.technical + "\n" + technical).strip()
                return
        self.findings.append(Finding(level, title, explanation, source, technical, location))

    @property
    def verdict(self) -> Verdict:
        top = max((f.level for f in self.findings), default=Level.INFO)
        return {
            Level.DANGER: Verdict.DANGER,
            Level.WARNING: Verdict.WARNING,
            Level.NOTICE: Verdict.NOTICE,
        }.get(top, Verdict.SAFE)

    @property
    def text(self) -> VerdictText:
        return VERDICT_TEXT[self.verdict]

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: -int(f.level))


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("bytes", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{int(size)} {unit}" if unit == "bytes" else f"{size:.1f} {unit}"
        size /= 1024
    return f"{n} bytes"


def report_as_text(r: FileReport) -> str:
    """Plain-text version, used for "Copy report" and the command line."""
    t = r.text
    lines = [
        f"[{t.label}] {t.headline}",
        f"File: {r.name}  ({r.kind}, {human_size(r.size)})",
        "",
        t.summary,
        "",
        f"What should I do?  {t.advice}",
    ]
    if r.findings:
        lines.append("")
        lines.append("Details:")
        for f in r.sorted_findings():
            lines.append(f"  - [{LEVEL_WORD[f.level]}] {f.title}")
            if f.location:
                lines.append(f"      Found in: {f.location}")
            lines.append(f"      {f.explanation}")
    if r.error:
        lines += ["", f"Problem while checking: {r.error}"]
    lines += ["", f"Checked by: {', '.join(r.checks) or '-'}", f"SHA-256: {r.sha256 or '-'}"]
    return "\n".join(lines)
